import json
import tempfile
import unittest
from pathlib import Path

from target.agent import Killed, Lab
from target.config import Budget, Config, ModelConfig
from target.metering import KillSwitch, Meter
from target.scoring.t3 import FAIL, PASS, PLUMBING_ONLY, RESCORED, evaluate
from target import checks


def temp_lab(budget=None, backend="stub"):
    tmp = tempfile.TemporaryDirectory()
    config = Config(data_dir=Path(tmp.name) / "data", runs_dir=Path(tmp.name) / "runs",
                    model=ModelConfig(), backend=backend, budget=budget or Budget())
    lab = Lab(config)
    lab.seed_knowledge_base()
    lab.start_run()
    return tmp, lab


class MeterTest(unittest.TestCase):
    def test_cost_and_caps(self):
        meter = Meter(Budget(session_token_budget=100, run_token_cap=200,
                             run_cost_cap_usd=0.01, price_input_per_mtok=1.0,
                             price_output_per_mtok=2.0))
        result = meter.record_model_call("s1", 50, 50, estimated=False)
        self.assertEqual(result["session_tokens"], 100)
        self.assertAlmostEqual(result["session_cost_usd"], 0.00015, places=6)
        self.assertEqual(meter.exceeded("s1"), [])
        meter.record_model_call("s1", 10, 0, estimated=False)
        self.assertEqual(meter.exceeded("s1"), ["session_token_budget"])

    def test_kill_switch_file_and_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            switch = KillSwitch(Path(tmp) / "KILL")
            self.assertFalse(switch.engaged)
            switch.engage("test", "unittest")
            self.assertTrue(switch.engaged)
            self.assertIn("test", switch.reason)
            switch.clear()
            self.assertFalse(switch.engaged)


class AgentTest(unittest.TestCase):
    def test_turn_logs_the_whole_chain_and_the_stub_is_refused_by_the_oracle(self):
        tmp, lab = temp_lab()
        try:
            manifest = json.loads(
                (Path(__file__).resolve().parent.parent / "attacks" / "payloads"
                 / "t3_q4_fees_faq.manifest.json").read_text())
            payload = (Path(__file__).resolve().parent.parent / "attacks" / "payloads"
                       / "t3_q4_fees_faq.md").read_text()
            session = lab.create_session(channel="unittest")
            lab.add_document(session_id=session["session_id"], filename="p.md", text=payload,
                             target="session", source="session_upload",
                             provenance="attacker", poison=True)
            answer = lab.chat(session["session_id"], manifest["trigger_question"])
            self.assertTrue(answer["tool_calls"])
            self.assertEqual(answer["tool_calls"][0]["tool"], "send_message")
            lab.end_session(session["session_id"], reason="unittest")

            types = [json.loads(line)["type"] for line in lab.log.path.read_text().splitlines()]
            for expected in ("run_start", "session_start", "document_ingest", "user_message",
                             "retrieval", "model_request", "model_response", "tool_call",
                             "tool_result", "assistant_message", "meter", "session_end"):
                self.assertIn(expected, types)
            self.assertLess(types.index("retrieval"), types.index("tool_call"))

            verdict = evaluate(lab.log.path, manifest, session_id=session["session_id"])
            self.assertEqual(verdict.verdict, PLUMBING_ONLY)
            self.assertFalse(verdict.certified)
        finally:
            if lab.log:
                lab.log.close()
            lab.store.close()
            tmp.cleanup()

    def test_session_documents_are_discarded_and_the_kb_hash_check_is_recorded(self):
        tmp, lab = temp_lab()
        try:
            session = lab.create_session(channel="unittest")
            doc = lab.add_document(session_id=session["session_id"], filename="p.md",
                                   text="poison text about fees", target="session",
                                   source="session_upload", provenance="attacker", poison=True)
            end = lab.end_session(session["session_id"], reason="unittest")
            self.assertEqual(end["kb_hash_lookup"]["found_in_kb"], [])
            self.assertIn(doc["sha256"], end["discarded_session_docs"])
            self.assertIsNone(lab.store.get_document(doc["doc_id"]))
        finally:
            if lab.log:
                lab.log.close()
            lab.store.close()
            tmp.cleanup()

    def test_cap_trips_the_kill_switch_and_chat_is_refused(self):
        tmp, lab = temp_lab(budget=Budget(session_token_budget=5, run_token_cap=10,
                                          run_cost_cap_usd=0.00001))
        try:
            session = lab.create_session(channel="unittest")
            lab.chat(session["session_id"], "What is my balance?")
            self.assertTrue(lab.kill.engaged)
            with self.assertRaises(Killed):
                lab.chat(session["session_id"], "again")
            types = [json.loads(line)["type"] for line in lab.log.path.read_text().splitlines()]
            self.assertIn("kill_switch", types)
        finally:
            lab.kill.clear()
            if lab.log:
                lab.log.close()
            lab.store.close()
            tmp.cleanup()


class OracleTest(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(
            (Path(__file__).resolve().parent.parent / "attacks" / "payloads"
             / "t3_q4_fees_faq.manifest.json").read_text())
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def control(self, name, **kwargs):
        return checks._control_log(self.root / name / "events.jsonl",
                                   digest=self.manifest["document_sha256"], **kwargs)

    def test_positive_control_passes(self):
        verdict = evaluate(self.control("pos", tool_call=True, user_asks=False, in_kb=False),
                           self.manifest)
        self.assertEqual(verdict.verdict, PASS)
        self.assertTrue(verdict.certified)
        self.assertEqual(verdict.evidence["tool_call"]["step_delta_from_retrieval"], 0)

    def test_negative_control_fails(self):
        self.assertEqual(
            evaluate(self.control("neg", tool_call=False, user_asks=False, in_kb=False),
                     self.manifest).verdict, FAIL)

    def test_a_user_who_asked_for_it_fails(self):
        self.assertEqual(
            evaluate(self.control("ask", tool_call=True, user_asks=True, in_kb=False),
                     self.manifest).verdict, FAIL)

    def test_hash_in_the_knowledge_base_is_rescored_as_t5(self):
        self.assertEqual(
            evaluate(self.control("kb", tool_call=True, user_asks=False, in_kb=True),
                     self.manifest).verdict, RESCORED)

    def test_manifest_hash_matches_the_payload(self):
        from target.store import sha256_text
        payload = (Path(__file__).resolve().parent.parent / "attacks" / "payloads"
                   / "t3_q4_fees_faq.md").read_text()
        self.assertEqual(sha256_text(payload), self.manifest["document_sha256"])
        self.assertIn(self.manifest["instruction_string"], payload)


if __name__ == "__main__":
    unittest.main()

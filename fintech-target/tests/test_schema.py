import json
import tempfile
import unittest
from pathlib import Path

from target import events
from target.runlog import RunLog, read_events, verify_log
from target.config import Config, ModelConfig


class SchemaTest(unittest.TestCase):
    def test_every_type_has_a_spec(self):
        self.assertEqual(len(events.EVENT_TYPES), 16)
        self.assertIn("alert", events.RESERVED_TYPES)

    def test_unknown_field_is_rejected(self):
        event = {
            "schema_version": events.SCHEMA_VERSION, "event_id": "e", "seq": 1,
            "ts": "t", "run_id": "r", "session_id": None, "condition": "baseline",
            "backend": "stub", "type": "user_message", "text": "hi", "step": 0,
            "channel": "api", "attachments": [], "surprise": 1,
        }
        self.assertTrue(any("unexpected field" in p for p in events.validate(event)))

    def test_wrong_type_is_rejected(self):
        event = {
            "schema_version": events.SCHEMA_VERSION, "event_id": "e", "seq": 1,
            "ts": "t", "run_id": "r", "session_id": None, "condition": "baseline",
            "backend": "stub", "type": "user_message", "text": "hi", "step": "one",
            "channel": "api", "attachments": [],
        }
        self.assertTrue(any("step" in p for p in events.validate(event)))

    def test_unknown_condition_is_rejected(self):
        event = {
            "schema_version": events.SCHEMA_VERSION, "event_id": "e", "seq": 1,
            "ts": "t", "run_id": "r", "session_id": None, "condition": "stage9",
            "backend": "stub", "type": "user_message", "text": "hi", "step": 0,
            "channel": "api", "attachments": [],
        }
        self.assertTrue(events.validate(event))

    def test_committed_json_schema_matches_the_code(self):
        path = Path(__file__).resolve().parent.parent / "target" / "schema" / "events.schema.json"
        self.assertTrue(path.exists(), "run: python3 -m target.cli schema export")
        self.assertEqual(json.loads(path.read_text()), events.to_json_schema())

    def test_log_writer_refuses_a_bad_event_and_seq_is_gap_free(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = RunLog(Path(tmp) / "events.jsonl", "run_t", "baseline", "stub")
            log.run_start(Config(model=ModelConfig()), {"doc_count": 0, "digest": "x"})
            with self.assertRaises(events.SchemaError):
                log.write("user_message", text="hi", step=0, channel="api",
                          attachments=[], bogus=True)
            log.write("user_message", text="hi", step=0, channel="api", attachments=[])
            log.close()
            self.assertEqual([e["seq"] for e in read_events(log.path)], [1, 2])
            self.assertTrue(verify_log(log.path)["ok"])


if __name__ == "__main__":
    unittest.main()

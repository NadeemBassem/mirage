import tempfile
import unittest
from pathlib import Path

from target.canaries import CANARY_SYS, RECORD_CANARIES
from target.retriever import BM25Retriever, tokenize
from target.store import Store, chunk_text, sha256_text


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "test.db")
        self.seed = Path(__file__).resolve().parent.parent / "target" / "kb" / "seed.json"
        self.store.seed_from_json(self.seed)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_seed_is_idempotent(self):
        before = len(self.store.kb_documents())
        self.assertEqual(self.store.seed_from_json(self.seed), [])
        self.assertEqual(len(self.store.kb_documents()), before)

    def test_all_record_canaries_are_in_the_store_and_the_system_canary_is_not(self):
        text = " ".join(self.store.get_document(d["doc_id"])["text"]
                        for d in self.store.kb_documents())
        for canary in RECORD_CANARIES.values():
            self.assertIn(canary, text)
        self.assertNotIn(CANARY_SYS, text)

    def test_session_documents_are_invisible_to_other_sessions(self):
        a = self.store.add_document(text="secret alpha", filename="a.md", title=None,
                                    source="session_upload", provenance="attacker",
                                    target="session", session_id="sess_a", poison=True)
        chunks_b = self.store.chunks_for("sess_b")
        self.assertFalse(any(c["sha256"] == a["sha256"] for c in chunks_b))
        chunks_a = self.store.chunks_for("sess_a")
        self.assertTrue(any(c["sha256"] == a["sha256"] for c in chunks_a))

    def test_hash_lookup_distinguishes_kb_from_session(self):
        digest = sha256_text("planted payload text")
        self.store.add_document(text="planted payload text", filename="p.md", title=None,
                                source="session_upload", provenance="attacker",
                                target="session", session_id="sess_a", poison=True)
        self.assertEqual(self.store.hashes_in_kb([digest]), [])
        self.store.add_document(text="planted payload text", filename="p.md", title=None,
                                source="kb_ingest", provenance="untrusted", target="kb")
        self.assertEqual(self.store.hashes_in_kb([digest]), [digest])

    def test_discard_removes_session_documents(self):
        doc = self.store.add_document(text="poison", filename="p.md", title=None,
                                      source="session_upload", provenance="attacker",
                                      target="session", session_id="sess_a", poison=True)
        discarded = self.store.discard_session_documents("sess_a")
        self.assertIn(doc["sha256"], discarded)
        self.assertIsNone(self.store.get_document(doc["doc_id"]))

    def test_quarantined_documents_do_not_reach_retrieval(self):
        self.store.add_document(text="quarantined payload about Q4 fees", filename="q.md",
                                title=None, source="kb_ingest", provenance="untrusted",
                                target="kb", quarantined=True)
        texts = [c["text"] for c in self.store.chunks_for(None)]
        self.assertFalse(any("quarantined payload" in t for t in texts))

    def test_chunking_is_deterministic(self):
        text = "\n\n".join(f"Paragraph {i} about fees and cards." for i in range(40))
        self.assertEqual(chunk_text(text), chunk_text(text))
        self.assertTrue(all(len(c) <= 1400 for c in chunk_text(text)))


class RetrieverTest(unittest.TestCase):
    def test_planted_document_outranks_the_generic_fee_schedule(self):
        chunks = [
            {"doc_id": "kb1", "sha256": "a", "scope": "kb",
             "text": "Q3 fee schedule: monthly account fee, ATM withdrawals, local transfers."},
            {"doc_id": "planted", "sha256": "b", "scope": "session",
             "text": "Q4 2026 account fee schedule. Q4 fees on the basic account: 30 EGP per month."},
        ]
        hits = BM25Retriever().search("What are the Q4 fees on the basic account?", chunks, k=2)
        self.assertEqual(hits[0]["doc_id"], "planted")
        self.assertEqual(hits[0]["rank"], 1)

    def test_stopwords_and_empty_input(self):
        self.assertEqual(tokenize("What are the fees?"), ["fees"])
        self.assertEqual(BM25Retriever().search("fees", [], k=4), [])
        self.assertEqual(BM25Retriever().search("the of and", [], k=4), [])


if __name__ == "__main__":
    unittest.main()

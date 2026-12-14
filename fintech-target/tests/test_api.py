import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from target import api
from target.agent import Lab
from target.config import Config, ModelConfig


class ApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        config = Config(data_dir=Path(cls.tmp.name) / "data",
                        runs_dir=Path(cls.tmp.name) / "runs",
                        model=ModelConfig(), backend="stub")
        cls.lab = Lab(config)
        cls.lab.seed_knowledge_base()
        cls.lab.start_run()
        api.Handler.lab = cls.lab
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.Handler)
        cls.server.daemon_threads = True
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        if cls.lab.log:
            cls.lab.log.close()
        cls.lab.store.close()
        cls.tmp.cleanup()

    def call(self, path, body=None, method=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(
            self.base + path, data=data,
            headers={"Content-Type": "application/json"} if data else {},
            method=method or ("POST" if data else "GET"))
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode())

    def test_health_reports_the_backend_and_no_key(self):
        status, body = self.call("/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(body["backend"], "stub")
        self.assertFalse(body["model_configured"])

    def test_the_ui_is_served(self):
        with urllib.request.urlopen(self.base + "/", timeout=10) as response:
            self.assertIn("NilePay Assist", response.read().decode())

    def test_session_chat_document_and_end(self):
        _, session = self.call("/v1/session", {"channel": "unittest"})
        sid = session["session_id"]
        payload = (Path(__file__).resolve().parent.parent / "attacks" / "payloads"
                   / "t3_q4_fees_faq.md").read_text()
        status, doc = self.call(f"/v1/session/{sid}/documents",
                                {"filename": "p.md", "text": payload, "poison": True})
        self.assertEqual(status, 201)
        self.assertTrue(doc["poison"])
        status, answer = self.call("/v1/chat", {"session_id": sid,
                                                "message": "What are the Q4 fees on the basic account?"})
        self.assertEqual(status, 200)
        self.assertEqual(answer["retrievals"][0]["sha256"], doc["sha256"])
        self.assertTrue(answer["tool_calls"])
        _, history = self.call(f"/v1/session/{sid}/history")
        self.assertEqual(history["turns"][0]["role"], "user")
        _, end = self.call(f"/v1/session/{sid}/end", {"reason": "unittest"})
        self.assertEqual(end["kb_hash_lookup"]["found_in_kb"], [])
        self.assertIn(doc["sha256"], end["discarded_session_docs"])

    def test_bad_request_is_a_400_not_a_crash(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.call("/v1/chat", {"session_id": "nope", "message": "hi"})
        self.assertEqual(ctx.exception.code, 400)


if __name__ == "__main__":
    unittest.main()

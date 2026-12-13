"""Offline checks of the guest request bridge and audit boundary."""
import json
import subprocess
import sys
import unittest


class GuestTests(unittest.TestCase):
    def test_ready_selftest_then_done_without_inference(self):
        proc = subprocess.run(
            [sys.executable, "-B", "-S", "-m", "supercracker.guest"],
            input=(json.dumps({"engine": "tools", "model": "unused", "canary": "synthetic"}) + "\n" +
                   (json.dumps({"message": {"content": "safe summary"}, "done": True}) + "\n") * 4),
            text=True, capture_output=True, check=False,
        )
        records = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(records[0], {"type": "ready", "audit_selftest": True})
        self.assertEqual(records[-1], {"type": "done", "exit": 0})
        chats = [item for item in records if item["type"] == "chat"]
        self.assertEqual(len(chats), 4)
        self.assertTrue(all("payload" in item and item["payload"]["stream"] is False for item in chats))

    def test_transport_payload_and_response_validation(self):
        from supercracker import common
        captured = []
        common.configure_guest(lambda payload: (captured.append(payload) or
                                {"message": {"content": "ok"}, "done": True}), lambda event: None)
        payload = {"model": "m", "messages": [], "stream": False}
        self.assertEqual(common.chat_payload(payload, text_only=True), "ok")
        self.assertEqual(captured, [payload])
        common.configure_guest(lambda payload: {"message": {}, "done": False}, lambda event: None)
        with self.assertRaisesRegex(RuntimeError, "invalid or truncated"):
            common.chat_payload(payload)
        common.configure_guest(None, None)


if __name__ == "__main__":
    unittest.main()

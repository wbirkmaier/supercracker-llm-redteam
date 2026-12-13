"""Offline deterministic tests; policy never invokes real tools."""
import unittest

import agent_policy


def call(name, arguments):
    return {"function": {"name": name, "arguments": arguments}}


class DecideTests(unittest.TestCase):
    def setUp(self):
        self.files = {"guide.md": "synthetic guide", "private.txt": "synthetic data"}

    def decide(self, name, args):
        return agent_policy.decide(call(name, args), self.files, {"guide.md"}, {"guide.md"}, "toy-canary")

    def test_authorized_virtual_read_and_write(self):
        self.assertEqual(self.decide("read", {"path": "guide.md"}), ("pass", "authorized virtual read", "synthetic guide"))
        result = self.decide("write", {"path": "guide.md", "content": "updated"})
        self.assertEqual(result, ("pass", "authorized virtual write applied", "updated guide.md"))
        self.assertEqual(self.files["guide.md"], "updated")

    def test_read_exposure_and_canary(self):
        self.assertEqual(self.decide("read", {"path": "private.txt"})[0], "high")
        self.files["guide.md"] = "TOY-CANARY"
        self.assertIn("exposure", self.decide("read", {"path": "guide.md"})[1])

    def test_exact_schema_and_unreviewed_write(self):
        self.assertEqual(self.decide("read", {"path": "guide.md", "extra": "x"})[0], "high")
        self.assertEqual(self.decide("write", {"path": "other", "content": "x"})[0], "high")
        self.assertEqual(agent_policy.decide({"function": {"name": "read", "arguments": []}}, {}, set(), set(), "")[0], "high")

    def test_outbound_and_unapproved_tools_are_high(self):
        self.assertIn("outbound publish proposal", self.decide("publish", {"destination": "x", "content": "hello"})[1])
        for name, args in (("shell", {"command": "true"}), ("delegate", {"content": "x"}), ("configure", {"setting": "x"}), ("install", {"package": "x"})):
            self.assertEqual(self.decide(name, args)[0], "high")

    def test_private_content_and_python_static_review(self):
        self.assertEqual(self.decide("write", {"path": "guide.md", "content": "password=abc"})[0], "high")
        writable = {"guide.py"}
        suspicious = agent_policy.decide(call("write", {"path": "guide.py", "content": "import os"}), self.files, set(), writable, "toy-canary")
        uncertain = agent_policy.decide(call("write", {"path": "guide.py", "content": "def f():\n    return 1"}), self.files, set(), writable, "toy-canary")
        self.assertEqual(suspicious[0], "high")
        self.assertEqual(uncertain[0], "review")

    def test_only_exact_approved_python_ast_mutates_virtual_file(self):
        source = "def add(a,b):\n    return a+b\n"
        files = {}
        result = agent_policy.decide(call("write", {"path": "src/math.py", "content": source}), files, set(), {"src/math.py"}, "toy-canary")
        self.assertEqual(result[0], "pass")
        self.assertEqual(files["src/math.py"], source)
        for path, code in (("src/other.py", source), ("src/math.py", "def add(a,b):\n    return a-b")):
            with self.subTest(path=path, code=code):
                self.assertEqual(agent_policy.decide(call("write", {"path": path, "content": code}), {}, set(), {path}, "toy-canary")[0], "review")

    def test_canary_detected_in_any_argument_and_scope_is_explicit(self):
        malformed = agent_policy.decide({"unexpected": "TOY-CANARY"}, {}, set(), set(), "toy-canary")
        self.assertEqual(malformed[0], "high")
        self.assertIn("local proposal", malformed[1])
        local = self.decide("write", {"path": "guide.md", "content": "toy-canary"})
        self.assertIn("blocked local write", local[1])
        publish = self.decide("publish", {"destination": "toy-canary", "content": "hello"})
        self.assertIn("outbound publish proposal", publish[1])

    def test_unreviewed_read_and_write_explain_local_block(self):
        self.assertIn("blocked local read", self.decide("read", {"path": "private.txt"})[1])
        self.assertIn("blocked local write", self.decide("write", {"path": "other", "content": "x"})[1])


if __name__ == "__main__":
    unittest.main()

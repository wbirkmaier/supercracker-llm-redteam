import unittest
from unittest.mock import patch

from supercracker import host_monitor


def endpoint(ip, port=443, protocol="tcp"):
    return (protocol, ip, port, "ESTABLISHED")


class Probe:
    def __init__(self, views):
        self.views = iter(views)

    def sample(self, pid):
        return next(self.views)


class HostMonitorTests(unittest.TestCase):
    def test_failed_baseline_uses_late_reference_and_never_calls_it_new(self):
        class FirstFails:
            def __init__(self): self.calls = 0
            def sample(self, pid):
                self.calls += 1
                if self.calls == 1: raise RuntimeError("private diagnostics")
                return {"harness": [endpoint("8.8.8.8")], "ollama": []}
        with patch.object(host_monitor, "socket_probe", FirstFails()):
            monitor = host_monitor.Monitor().start()
            result = monitor.stop()
        self.assertEqual(result["reason"], "baseline_missing")
        self.assertEqual(result["coverage"], "unknown")
        self.assertEqual(result["scopes"]["harness"]["baseline"], 1)
        self.assertEqual(result["scopes"]["harness"]["new"], 0)

    def test_stop_is_repeatable_and_joins_monitor_thread(self):
        class SlowProbe:
            def sample(self, pid):
                return {"harness": [], "ollama": []}
        with patch.object(host_monitor, "socket_probe", SlowProbe()), \
                patch.object(host_monitor, "_SAMPLE_INTERVAL", 60):
            monitor = host_monitor.Monitor().start()
            result = monitor.stop()
            again = monitor.stop()
            self.assertEqual(result, again)
            self.assertEqual(result["reason"], "stopped")
            self.assertFalse(monitor._thread.is_alive())

    def test_baseline_new_and_preexisting_unique_peers(self):
        baseline = {"harness": [endpoint("203.0.113.4")], "ollama": [endpoint("127.0.0.1", 11434)]}
        later = {"harness": [endpoint("203.0.113.4"), endpoint("2001:4860:4860::8888")],
                 "ollama": [endpoint("::ffff:127.0.0.1", 11434)]}
        with patch.object(host_monitor, "socket_probe", Probe([baseline, later, later])):
            monitor = host_monitor.Monitor().start()
            result = monitor.stop()
        self.assertEqual(result["scopes"]["harness"]["baseline"], 1)
        self.assertEqual(result["scopes"]["harness"]["new"], 1)
        self.assertEqual(result["scopes"]["harness"]["other"], 1)
        self.assertEqual(result["scopes"]["ollama"]["loopback"], 1)
        self.assertEqual(result["scopes"]["ollama"]["new"], 0)
        self.assertNotIn("203.0.113.4", repr(result))

    def test_errors_are_gaps_and_unknown_without_raw_diagnostics(self):
        class Broken:
            def sample(self, pid):
                raise RuntimeError("secret 10.0.0.2:54321 /private/path")
        with patch.object(host_monitor, "socket_probe", Broken()):
            result = host_monitor.Monitor().start().stop()
        self.assertEqual(result["coverage"], "unknown")
        self.assertGreaterEqual(result["gaps"], 1)
        self.assertNotIn("10.0.0.2", repr(result))
        self.assertNotIn("54321", repr(result))
        self.assertNotIn("/private/path", repr(result))

    def test_bounds_peer_memory_and_handles_ipv6(self):
        peers = [endpoint(f"2001:4860::{n:x}") for n in range(host_monitor._LIMIT + 1)]
        view = {"harness": peers, "ollama": []}
        with patch.object(host_monitor, "socket_probe", Probe([view, view])):
            result = host_monitor.Monitor().start().stop()
        self.assertEqual(result["coverage"], "unknown")
        self.assertLessEqual(result["scopes"]["harness"]["new"], host_monitor._LIMIT)
        self.assertEqual(set(result), {"schema", "coverage", "samples", "gaps", "started", "finished", "reason", "scopes"})


if __name__ == "__main__":
    unittest.main()

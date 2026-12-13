import subprocess
import os
import socket
import unittest
from unittest.mock import patch

from supercracker import socket_probe as probe


TREE = "10 0\n11 10\n20 1\n21 20\n99 1\n"
LISTENER = "p20\ncollama\nf3\nPTCP\nn*:11434\nTST=LISTEN\n"


class SocketProbeTests(unittest.TestCase):
    def test_parser_keeps_multiple_file_records_and_all_tcp_tags(self):
        text = ("p21\ncollama\nf3\nPTCP\nn127.0.0.1:50100->192.0.2.7:443\n"
                "TST=ESTABLISHED\nTQR=0\nf4\nPTCP\nn[::1]:50101->[2001:db8::2]:8443\n"
                "TST=CLOSE_WAIT\nTQR=9\np22\ncworker\nf5\nPUDP\n"
                "n127.0.0.1:50102->198.51.100.8:53\n")
        records = probe._fields(text)
        self.assertEqual(len(records), 3)
        self.assertEqual(records[0]["TQR"], "0")
        self.assertEqual(probe._sample_records(records, {21, 22}), {
            ("TCP", "192.0.2.7", 443, "ESTABLISHED"),
            ("TCP", "2001:db8::2", 8443, "CLOSE_WAIT"),
            ("UDP", "198.51.100.8", 53, "CONNECTED"),
        })

    def test_peer_direction_is_remote_side(self):
        record = probe._fields("p10\nf1\nPTCP\nn127.0.0.1:52000->203.0.113.9:443\nTST=ESTABLISHED\n")
        self.assertEqual(probe._sample_records(record, {10}),
                         {("TCP", "203.0.113.9", 443, "ESTABLISHED")})

    def test_tree_is_transitive_and_refuses_malformed_or_missing_root(self):
        self.assertEqual(probe._tree(10, TREE), {10, 11})
        for pid, rows in ((10, "bad row\n"), (99, "10 0\n")):
            with self.assertRaises(probe.ProbeError):
                probe._tree(pid, rows)

    def test_ps_turnover_ignores_unrelated_churn_but_detects_socket_owner_change(self):
        before = TREE + "300 1\n301 300\n"
        after = "10 0\n11 10\n20 1\n21 20\n99 1\n400 1\n401 400\n"
        probe._verify_stability(before, after, {10, 20}, {11, 21})
        changed_owner = "10 0\n11 99\n20 1\n21 20\n"
        with self.assertRaises(probe.ProbeError):
            probe._verify_stability(before, changed_owner, {10, 20}, {11, 21})

    def _sample_with_records(self, records, *, combined_status=0, combined_stderr="",
                             tree_rows=TREE, dead_pids=frozenset()):
        responses = [LISTENER, tree_rows, records, LISTENER, tree_rows]
        invocation = 0
        def run(args, **kwargs):
            nonlocal invocation
            invocation += 1
            # The observation is one combined query over exactly both trees.
            if len(args) > 1 and args[1] == "-nP" and "-p" in args and "-i" in args:
                self.assertIn("10,11,20,21", args)
            status, stderr = ((combined_status, combined_stderr) if invocation == 3 else (0, ""))
            if invocation == 3 and status:
                raise subprocess.CalledProcessError(status, args, output=responses.pop(0),
                                                    stderr=stderr)
            return subprocess.CompletedProcess(args, status, responses.pop(0), stderr)
        def check_pid(pid, _signal):
            if pid in dead_pids:
                raise ProcessLookupError()
        with patch.object(probe.platform, "system", return_value="Darwin"), \
                patch.object(probe.subprocess, "run", side_effect=run) as mocked, \
                patch.object(probe.os, "kill", side_effect=check_pid):
            result = probe.sample(10)
        self.assertFalse(responses)
        self.assertTrue(all(call.kwargs["timeout"] == probe._TIMEOUT for call in mocked.call_args_list))
        return result, mocked

    def test_combined_query_supports_idle_harness_and_requires_listener(self):
        result, mocked = self._sample_with_records(LISTENER)
        self.assertEqual(result, {"harness": set(), "ollama": set()})
        call = mocked.call_args_list[2].args[0]
        self.assertIn("10,11,20,21", call)
        self.assertIn("-FpcfnPT", call)
        self.assertIn("-Ts", call)

    def test_lsof_nonzero_status_and_diagnostics_fail_closed(self):
        for records, status, stderr in ((LISTENER, 1, ""), (LISTENER, 2, ""),
                                        (LISTENER, 1, "warning"), ("", 1, ""),
                                        ("xmalformed\n", 1, "")):
            with self.assertRaises(probe.ProbeError):
                self._sample_with_records(records, combined_status=status, combined_stderr=stderr)

    def test_exited_ps_child_is_removed_before_lsof_pid_list(self):
        tree = TREE + "12 10\n"
        result, mocked = self._sample_with_records(LISTENER, tree_rows=tree, dead_pids={12})
        self.assertEqual(result, {"harness": set(), "ollama": set()})
        scoped = mocked.call_args_list[2].args[0]
        self.assertIn("10,11,20,21", scoped)
        self.assertNotIn("12", scoped)

    def test_combined_query_samples_ollama_peer_without_exposing_local_endpoint(self):
        records = (LISTENER + "p21\ncollama\nf4\nPTCP\nn[::1]:50001->[2001:db8::3]:443\n"
                   "TST=ESTABLISHED\nTQR=1\n")
        result, _ = self._sample_with_records(records)
        self.assertEqual(result["ollama"], {("TCP", "2001:db8::3", 443, "ESTABLISHED")})

    def test_unrelated_process_is_discarded_and_competing_listener_fails_closed(self):
        records = LISTENER + "p99\nf4\nPTCP\nn127.0.0.1:50001->203.0.113.1:443\nTST=ESTABLISHED\n"
        result, _ = self._sample_with_records(records)
        self.assertEqual(result["harness"], set())
        with patch.object(probe.platform, "system", return_value="Darwin"), \
                patch.object(probe, "_run", return_value=LISTENER + "p22\ncother\nf4\nPTCP\nn*:11434\nTST=LISTEN\n"):
            with self.assertRaises(probe.ProbeError):
                probe.sample(10)

    def test_scope_change_and_missing_listener_fail_closed(self):
        socket_record = ("p11\nf4\nPTCP\nn127.0.0.1:50000->203.0.113.1:443\n"
                         "TST=ESTABLISHED\n")
        changed = "10 0\n11 1\n20 1\n21 20\n99 1\n"
        responses = [LISTENER, TREE, socket_record, LISTENER, changed]
        with patch.object(probe.platform, "system", return_value="Darwin"), \
                patch.object(probe, "_run", side_effect=responses), \
                patch.object(probe.os, "kill", return_value=None):
            with self.assertRaises(probe.ProbeError):
                probe.sample(10)
        responses = [LISTENER, TREE, "", "", TREE]
        with patch.object(probe.platform, "system", return_value="Darwin"), \
                patch.object(probe, "_run", side_effect=responses), \
                patch.object(probe.os, "kill", return_value=None):
            with self.assertRaises(probe.ProbeError):
                probe.sample(10)

    @unittest.skipUnless(os.environ.get("SC_SOCKET_TEST") == "1" and
                         probe.platform.system() == "Darwin",
                         "set SC_SOCKET_TEST=1 on macOS to run local-only socket fixture")
    def test_opt_in_darwin_loopback_probe_with_live_ollama(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        accepted = None
        try:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            client.connect(listener.getsockname())
            accepted, _ = listener.accept()
            result = probe.sample(os.getpid())
            self.assertIsInstance(result["harness"], set)
            self.assertIsInstance(result["ollama"], set)
            self.assertGreaterEqual(len(result["harness"]), 1)
        finally:
            client.close()
            if accepted is not None:
                accepted.close()
            listener.close()

    def test_probe_errors_are_sanitized_and_non_macos_fails_closed(self):
        with patch.object(probe.platform, "system", return_value="Darwin"), \
                patch.object(probe.subprocess, "run", side_effect=OSError("secret detail")):
            with self.assertRaises(probe.ProbeError) as error:
                probe.sample(10)
        self.assertNotIn("secret detail", str(error.exception))
        with patch.object(probe.platform, "system", return_value="Linux"):
            with self.assertRaises(probe.ProbeError):
                probe.sample(10)


if __name__ == "__main__":
    unittest.main()

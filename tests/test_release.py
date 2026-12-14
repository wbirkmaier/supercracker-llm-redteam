import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "verify_release.py"


class ReleaseVerificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        (self.directory / "dependency-sbom.json").write_text(json.dumps({"spdxVersion": "SPDX-2.3", "packages": []}))
        self.make_archive()
        self.manifest()

    def tearDown(self):
        self.temp.cleanup()

    def make_archive(self, name="source/safe.txt", kind=tarfile.REGTYPE, link=""):
        with tarfile.open(self.directory / "source.tar.gz", "w:gz") as archive:
            item = tarfile.TarInfo(name)
            item.type = kind
            item.linkname = link
            data = b"synthetic content"
            item.size = len(data) if kind == tarfile.REGTYPE else 0
            archive.addfile(item, io.BytesIO(data) if item.size else None)

    def manifest(self, extra=""):
        names = ("source.tar.gz", "dependency-sbom.json")
        content = "".join(f"{hashlib.sha256((self.directory / n).read_bytes()).hexdigest()}  {n}\n" for n in names)
        (self.directory / "SHA256SUMS").write_text(content + extra)

    def run_verifier(self, timeout=15):
        return subprocess.run([str(SCRIPT), "--directory", str(self.directory)], capture_output=True, text=True, timeout=timeout)

    def test_valid_fixture_passes(self):
        result = self.run_verifier()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("does not authenticate", result.stdout)

    def test_cli_completes_within_timeout(self):
        result = self.run_verifier(timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_workflow_git_archive_directory_headers_pass(self):
        with tarfile.open(self.directory / "source.tar.gz", "w:gz") as archive:
            for name, kind in (("source/", tarfile.DIRTYPE), ("source/pkg/", tarfile.DIRTYPE)):
                item = tarfile.TarInfo(name)
                item.type = kind
                archive.addfile(item)
            item = tarfile.TarInfo("source/pkg/code.py")
            data = b"pass\n"
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
        self.manifest()
        result = self.run_verifier()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_gzip_failure_has_no_traceback(self):
        (self.directory / "source.tar.gz").write_bytes(b"\x1f\x8b\x08\x04" + b"x" * 64)
        self.manifest()
        result = self.run_verifier()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Traceback", result.stderr)

    def test_checksum_mismatch_fails_without_asset_contents(self):
        (self.directory / "source.tar.gz").write_bytes(b"private fixture payload")
        result = self.run_verifier()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("private fixture payload", result.stderr)

    def test_manifest_extra_path_and_duplicate_fail(self):
        for extra in ("0" * 64 + "  ../escape\n", "0" * 64 + "  source.tar.gz\n"):
            self.manifest(extra)
            self.assertNotEqual(self.run_verifier().returncode, 0)

    def test_invalid_spdx_fails(self):
        (self.directory / "dependency-sbom.json").write_text('{"spdxVersion":"SPDX-2.3"}')
        self.manifest()
        self.assertNotEqual(self.run_verifier().returncode, 0)

    def test_malformed_extreme_spdx_numbers_fail_without_traceback(self):
        payloads = (
            b'{"spdxVersion":"SPDX-2.3","packages":[],"value":' + b"9" * 6000 + b"}",
            b'{"spdxVersion":"SPDX-2.3","packages":[],"value":NaN}',
            b'{"spdxVersion":"SPDX-2.3","packages":[],"value":Infinity}',
            b'{"spdxVersion":"SPDX-2.3","packages":[],"value":-Infinity}',
            b'{"spdxVersion":"SPDX-2.3","packages":[],"value":1e9999}',
            b'{"spdxVersion":"SPDX-2.3","packages":[],"value":1,"value":2}',
        )
        for payload in payloads:
            with self.subTest(payload=payload[:80]):
                (self.directory / "dependency-sbom.json").write_bytes(payload)
                self.manifest()
                result = self.run_verifier()
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("Traceback", result.stderr)
                self.assertNotIn(str(self.directory), result.stderr)

    def test_deeply_nested_spdx_fails_without_traceback(self):
        payload = b'{"spdxVersion":"SPDX-2.3","packages":[],"nested":' + b"[" * 12000 + b"0" + b"]" * 12000 + b"}"
        (self.directory / "dependency-sbom.json").write_bytes(payload)
        self.manifest()
        result = self.run_verifier()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Traceback", result.stderr)

    def test_unsafe_archive_paths_and_links_fail(self):
        for name, kind, link in (("../escape", tarfile.REGTYPE, ""), ("other/safe.txt", tarfile.REGTYPE, ""), ("source/./safe.txt", tarfile.REGTYPE, ""), ("source//safe.txt", tarfile.REGTYPE, ""), ("source/absolute", tarfile.SYMTYPE, "/etc/passwd"), ("source/hard", tarfile.LNKTYPE, "safe.txt"), ("source/", tarfile.DIRTYPE, "")):
            self.make_archive(name, kind, link)
            self.manifest()
            self.assertNotEqual(self.run_verifier().returncode, 0)

    def test_duplicate_member_path_fails(self):
        with tarfile.open(self.directory / "source.tar.gz", "w:gz") as archive:
            for _ in range(2):
                item = tarfile.TarInfo("source/safe.txt")
                item.size = 1
                archive.addfile(item, io.BytesIO(b"x"))
        self.manifest()
        self.assertNotEqual(self.run_verifier().returncode, 0)

    def test_oversized_asset_rejected_before_hashing(self):
        from importlib.util import module_from_spec, spec_from_file_location
        spec = spec_from_file_location("verify_release", SCRIPT)
        verifier = module_from_spec(spec)
        spec.loader.exec_module(verifier)
        (self.directory / "source.tar.gz").write_bytes(b"x")
        with patch.object(verifier, "MAX_ARCHIVE_COMPRESSED", 0), patch.object(verifier.hashlib, "sha256", side_effect=AssertionError("hashed oversized file")):
            with self.assertRaises(verifier.VerificationError):
                verifier.verify(self.directory)

    def test_size_budget_check_does_not_allocate_budget_sized_input(self):
        from importlib.util import module_from_spec, spec_from_file_location
        spec = spec_from_file_location("verify_release", SCRIPT)
        verifier = module_from_spec(spec)
        spec.loader.exec_module(verifier)
        (self.directory / "source.tar.gz").write_bytes(b"x")
        with patch.object(verifier, "MAX_ARCHIVE_COMPRESSED", 0):
            with self.assertRaises(verifier.VerificationError):
                verifier.verify(self.directory)

    def test_directory_only_archive_fails(self):
        with tarfile.open(self.directory / "source.tar.gz", "w:gz") as archive:
            for name in ("source/", "source/empty/"):
                member = tarfile.TarInfo(name)
                member.type = tarfile.DIRTYPE
                archive.addfile(member)
        self.manifest()
        result = self.run_verifier()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Traceback", result.stderr)

    def test_empty_archive_and_truncated_or_bad_crc_gzip_fail(self):
        with tarfile.open(self.directory / "source.tar.gz", "w:gz"):
            pass
        self.manifest()
        self.assertNotEqual(self.run_verifier().returncode, 0)
        self.make_archive()
        archive = (self.directory / "source.tar.gz").read_bytes()
        for damaged in (archive[:-5], archive[:-8] + bytes([archive[-8] ^ 1]) + archive[-7:]):
            (self.directory / "source.tar.gz").write_bytes(damaged)
            self.manifest()
            self.assertNotEqual(self.run_verifier().returncode, 0)

    def test_unexpected_directory_asset_fails(self):
        (self.directory / "extra").mkdir()
        self.assertNotEqual(self.run_verifier().returncode, 0)


if __name__ == "__main__":
    unittest.main()

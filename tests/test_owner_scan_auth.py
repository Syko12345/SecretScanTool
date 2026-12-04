import hashlib
import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from owner_scan_auth import enroll_owner_scan, main, verify_owner_scan


class OwnerScanAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temp_dir.name) / "owner_scans.json"

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_allows_login_when_scan_matches_owner(self) -> None:
        enroll_owner_scan("alice", "FaceVector:12345", self.database_path)

        self.assertTrue(verify_owner_scan("alice", "facevector:12345", self.database_path))

    def test_denies_login_when_scan_does_not_match_owner(self) -> None:
        enroll_owner_scan("alice", "FaceVector:12345", self.database_path)

        self.assertFalse(verify_owner_scan("alice", "FaceVector:wrong", self.database_path))

    def test_denies_login_for_unknown_account(self) -> None:
        self.assertFalse(verify_owner_scan("unknown", "FaceVector:12345", self.database_path))

    def test_empty_login_scan_is_denied_not_crash(self) -> None:
        enroll_owner_scan("alice", "FaceVector:12345", self.database_path)

        self.assertFalse(verify_owner_scan("alice", "   ", self.database_path))

    def test_enroll_rejects_empty_scan_and_account(self) -> None:
        with self.assertRaises(ValueError):
            enroll_owner_scan("alice", "  ", self.database_path)
        with self.assertRaises(ValueError):
            enroll_owner_scan("  ", "scan", self.database_path)

    def test_stored_record_is_salted_and_not_plain_sha256(self) -> None:
        enroll_owner_scan("alice", "FaceVector:12345", self.database_path)
        enroll_owner_scan("bob", "FaceVector:12345", self.database_path)

        data = json.loads(self.database_path.read_text())
        plain = hashlib.sha256(b"facevector:12345").hexdigest()
        self.assertNotIn(plain, self.database_path.read_text())
        self.assertNotEqual(data["alice"]["salt"], data["bob"]["salt"])
        self.assertNotEqual(data["alice"]["hash"], data["bob"]["hash"])

    def test_enroll_refuses_to_overwrite_without_replace(self) -> None:
        enroll_owner_scan("alice", "FaceVector:12345", self.database_path)

        with self.assertRaises(ValueError):
            enroll_owner_scan("alice", "Attacker", self.database_path)
        self.assertTrue(verify_owner_scan("alice", "FaceVector:12345", self.database_path))

        enroll_owner_scan("alice", "NewScan", self.database_path, replace=True)
        self.assertTrue(verify_owner_scan("alice", "NewScan", self.database_path))

    @unittest.skipIf(os.name != "posix", "POSIX permissions only")
    def test_database_is_owner_only(self) -> None:
        enroll_owner_scan("alice", "FaceVector:12345", self.database_path)

        mode = stat.S_IMODE(self.database_path.stat().st_mode)
        self.assertEqual(mode, 0o600)

    def test_legacy_sha256_record_verifies_and_is_upgraded(self) -> None:
        legacy = hashlib.sha256(b"facevector:12345").hexdigest()
        self.database_path.write_text(json.dumps({"alice": legacy}))

        self.assertFalse(verify_owner_scan("alice", "wrong", self.database_path))
        self.assertEqual(json.loads(self.database_path.read_text())["alice"], legacy)

        self.assertTrue(verify_owner_scan("alice", "FaceVector:12345", self.database_path))
        upgraded = json.loads(self.database_path.read_text())["alice"]
        self.assertIsInstance(upgraded, dict)
        self.assertTrue(verify_owner_scan("alice", "FaceVector:12345", self.database_path))


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db = str(Path(self.temp_dir.name) / "owner_scans.json")

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def run_cli(self, *argv: str, stdin: str | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        patches = []
        if stdin is not None:
            fake_stdin = io.StringIO(stdin)
            fake_stdin.isatty = lambda: False  # type: ignore[method-assign]
            patches.append(mock.patch("sys.stdin", fake_stdin))
        for p in patches:
            p.start()
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = main(["--database", self.db, *argv])
        finally:
            for p in patches:
                p.stop()
        return code, out.getvalue(), err.getvalue()

    def test_enroll_and_login_via_stdin(self) -> None:
        self.assertEqual(self.run_cli("enroll", "alice", stdin="FaceVector:12345\n")[0], 0)
        self.assertEqual(self.run_cli("login", "alice", stdin="FaceVector:12345\n")[0], 0)
        self.assertEqual(self.run_cli("login", "alice", stdin="nope\n")[0], 1)

    def test_empty_login_scan_returns_denied(self) -> None:
        self.run_cli("enroll", "alice", "FaceVector:12345")
        code, out, _ = self.run_cli("login", "alice", "   ")
        self.assertEqual(code, 1)
        self.assertIn("denied", out)

    def test_errors_are_reported_without_traceback(self) -> None:
        self.run_cli("enroll", "alice", "FaceVector:12345")
        code, _, err = self.run_cli("enroll", "alice", "Other")
        self.assertEqual(code, 2)
        self.assertIn("already enrolled", err)

        Path(self.db).write_text("{not json")
        code, _, err = self.run_cli("login", "alice", "FaceVector:12345")
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", err)


if __name__ == "__main__":
    unittest.main()

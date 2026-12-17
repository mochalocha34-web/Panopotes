import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "prototype"))

from audit import AuditLog, verify_chain
from jail import JailError, resolve_jailed_path


class TestJail(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "notes").mkdir()
        (self.root / "notes" / "hello.txt").write_text("hi", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_valid_paths(self) -> None:
        p = resolve_jailed_path(self.root, "notes/hello.txt", must_exist=True)
        self.assertEqual(p, (self.root / "notes" / "hello.txt").resolve())

    def test_blocks_traversal_and_specials(self) -> None:
        bad_paths = [
            "../secret.txt",
            "notes/../../secret.txt",
            "C:\\Windows\\System32\\cmd.exe",
            "/etc/passwd",
            "\\\\server\\share\\file.txt",
            "file.txt:ads_stream",
            "CON",
            "nul.txt",
            "bad\x00name.txt",
            "trailing_dot.",
            "trailing_space ",
        ]
        for bp in bad_paths:
            with self.subTest(path=bp):
                with self.assertRaises(JailError):
                    resolve_jailed_path(self.root, bp)

    def test_blocks_symlink_escape(self) -> None:
        outside = Path(self.tmp.name).parent / "outside_target.txt"
        link = self.root / "escape_link"
        try:
            link.symlink_to(outside)
        except OSError:
            self.skipTest("Symlink creation not permitted")
        with self.assertRaises(JailError):
            resolve_jailed_path(self.root, "escape_link")


class TestAuditChain(unittest.TestCase):
    def test_chain_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            log = AuditLog(log_path)
            log.append(phase="pre_act", tool="click", params={"x": 10, "y": 20}, decision="pending")
            log.append(phase="post_act", tool="click", params={"x": 10, "y": 20}, decision="approved")

            ok, count, msg = verify_chain(log_path)
            self.assertTrue(ok, msg)
            self.assertEqual(count, 2)

            # Tamper with line 1
            lines = log_path.read_text(encoding="utf-8").splitlines()
            lines[0] = lines[0].replace('"x": 10', '"x": 999')
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            ok2, _, _ = verify_chain(log_path)
            self.assertFalse(ok2)


if __name__ == "__main__":
    unittest.main()

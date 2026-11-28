"""CI gate uses index blobs; dummy token constructed at runtime, never a live key."""
import contextlib
import hashlib
import importlib.util
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.ci_gate import main


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], stderr=subprocess.PIPE)


class CIGateTests(unittest.TestCase):
    def test_index_not_worktree_high_blocks_and_logs_no_secret(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            git(root, "init", "-q")
            token = "AK" + "IA" + "Z" * 16
            source = root / "app.txt"
            source.write_text(token)
            git(root, "add", ".")
            source.write_text("clean working tree")
            log = io.StringIO()
            with contextlib.redirect_stdout(log):
                self.assertEqual(main([str(root), "--staged"]), 1)
            self.assertNotIn(token, log.getvalue())
            source.write_text("clean staged")
            git(root, "add", ".")
            source.write_text(token)  # unstaged data must not affect pre-commit
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(root), "--staged"]), 0)
            git(root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                "commit", "-qm", "clean")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(root)]), 0)
            git(root, "rm", "-f", "app.txt")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(root), "--staged"]), 0)

    def test_policy_is_exact_hash_not_path_exclusion_and_caps_fail(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            git(root, "init", "-q")
            source = root / "fixture.txt"
            data = ("gh" + "p_" + "x" * 36).encode()
            source.write_bytes(data)
            policy = {"allowlist": [{"path": "fixture.txt", "sha256": hashlib.sha256(data).hexdigest(),
                                     "reason": "dummy positive control"}]}
            (root / ".caecilia-ci.json").write_text(json.dumps(policy))
            git(root, "add", ".")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(root), "--staged"]), 0)
            source.write_bytes(data + b"changed")
            git(root, "add", ".")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(root), "--staged"]), 2)
            source.write_bytes(b"x" * 200001)
            (root / ".caecilia-ci.json").unlink()
            git(root, "add", "-A")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(root), "--staged"]), 2)

    def test_skipped_scanner_directory_cannot_hide_tracked_secret(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            git(root, "init", "-q")
            (root / "reports").mkdir()
            (root / "reports/hidden.txt").write_text("AK" + "IA" + "X" * 16)
            git(root, "add", ".")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(root), "--staged"]), 1)
            oid = git(root, "hash-object", "reports/hidden.txt").decode().strip()
            git(root, "update-index", "--add", "--cacheinfo", f"120000,{oid},link")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(root), "--staged"]), 2)

    def test_type_changes_and_medium_saturation(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            git(root, "init", "-q")
            source = root / "app.txt"
            source.write_text("dummy-link-target")
            oid = git(root, "hash-object", "-w", "app.txt").decode().strip()
            git(root, "update-index", "--add", "--cacheinfo", f"120000,{oid},app.txt")
            git(root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "link")
            source.write_text("AK" + "IA" + "Z" * 16)
            secret_oid = git(root, "hash-object", "-w", "app.txt").decode().strip()
            git(root, "update-index", "--cacheinfo", f"100644,{secret_oid},app.txt")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(root), "--staged"]), 1)
            source.write_text('password = "dummyvalue"\n' * 201)
            medium_oid = git(root, "hash-object", "-w", "app.txt").decode().strip()
            git(root, "update-index", "--cacheinfo", f"100644,{medium_oid},app.txt")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([str(root), "--staged"]), 0)
            git(root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "file")
            git(root, "update-index", "--cacheinfo", f"120000,{oid},app.txt")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(root), "--staged"]), 2)

    def test_installer_refuses_existing_hook(self):
        spec = importlib.util.spec_from_file_location("hook_install", Path(__file__).with_name("install-hook.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            git(root, "init", "-q")
            hook = module.install(root)
            self.assertIn("tools/ci_gate.py --staged", hook.read_text())
            with self.assertRaises(FileExistsError):
                module.install(root)


if __name__ == "__main__":
    unittest.main()

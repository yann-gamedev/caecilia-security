"""M5 preparation and runner logic only; no container, PoC or target execution."""
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from core.sandbox import prepare
from sandbox import run_poc

IMAGE = "sha256:" + "a" * 64


class SandboxTests(unittest.TestCase):
    def fixture(self, root):
        workspace = root / "workspace"
        run_dir = workspace / "fixture/runs/r1"
        submission = run_dir / "fixture/reports/submissions/test-1"
        submission.mkdir(parents=True)
        poc = submission / "poc.py"
        poc.write_bytes(b"# data only; never run this\n")
        ledger = {"schema": "caecilia.ledger/1", "target_id": "fixture", "runs": [{
            "run_id": "r1", "workspace": "runs/r1", "state": "test_complete", "phases": [{
                "phase": "test", "status": "ok", "artifacts": {"poc": {
                    "ref": "reports/submissions/test-1/poc.py",
                    "sha256": hashlib.sha256(poc.read_bytes()).hexdigest()}}}]}]}
        ledger_path = workspace / "fixture/ledger.json"
        ledger_path.write_text(json.dumps(ledger))
        input_dir = root / "quoted '$ space" / "input"
        input_dir.mkdir(parents=True)
        (input_dir / "fixture.c").write_text("/* data */")
        return workspace, input_dir, poc, ledger_path

    def test_prepare_only_immutable_history_and_safe_command(self):
        with tempfile.TemporaryDirectory() as scratch:
            workspace, inputs, poc, ledger = self.fixture(Path(scratch))
            original = ledger.read_bytes()
            with mock.patch("subprocess.Popen") as spawn:
                first = prepare(workspace, "fixture", "r1", inputs, IMAGE)
                second = prepare(workspace, "fixture", "r1", inputs, IMAGE, "podman")
                spawn.assert_not_called()
            self.assertNotEqual(first, second)
            self.assertEqual(ledger.read_bytes(), original)
            script = first.read_text()
            for control in ("--network none", "--read-only ", "--user 10001:10001", "--pids-limit 32",
                            "--memory 128m", "--cap-drop ALL", "--pull=never", "--log-driver none",
                            "--security-opt no-new-privileges=true", "readonly,bind-recursive=disabled",
                            "sleep 30", "rm --force", "-i PATH=/usr/bin:/bin", "ulimit -f 64",
                            "collected_output_bytes=", "mode=1777", 'dd if="$OUT"'):
                self.assertIn(control, script)
            # Container exists before the watchdog is armed, so a slow start is still killed.
            self.assertLess(script.index("docker create"), script.index("sleep 30"))
            self.assertLess(script.index("sleep 30"), script.index("docker start --attach"))
            self.assertIn("docker start --attach", script)
            self.assertNotIn("docker run ", script)
            self.assertNotIn("--read-only-tmpfs", script)  # Docker default: no extra tmpfs
            self.assertIn("'\"'\"'", script)  # shell quote survives apostrophe
            podman = second.read_text()
            self.assertIn("podman create", podman)
            self.assertIn("readonly,bind-nonrecursive", podman)
            self.assertIn("--read-only --read-only-tmpfs=false", podman)
            self.assertNotIn("--privileged", script)
            self.assertNotIn("docker.sock", script)
            poc.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                prepare(workspace, "fixture", "r1", inputs, IMAGE)
            with self.assertRaisesRegex(ValueError, "image must"):
                prepare(workspace, "fixture", "r1", inputs, "bad; command")
            with self.assertRaisesRegex(ValueError, "engine must"):
                prepare(workspace, "fixture", "r1", inputs, IMAGE, "docker; command")
            self.assertEqual(ledger.read_bytes(), original)

    def test_prepare_rejects_links_and_wrong_gate(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            workspace, inputs, poc, ledger = self.fixture(root)
            data = json.loads(ledger.read_text())
            data["runs"][0]["state"] = "completed"
            ledger.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "test_complete"):
                prepare(workspace, "fixture", "r1", inputs, IMAGE)
            try:
                (inputs / "link").symlink_to(poc)
            except OSError:
                return  # Windows without symlink permission; gate still tested
            with self.assertRaisesRegex(ValueError, "symlink"):
                prepare(workspace, "fixture", "r1", inputs, IMAGE)

    def test_wrapper_observes_exit_signal_timeout_and_output_cap(self):
        for rc, chunks, timeout, expected in (
                (0, [b"ok", b""], False, "exit"),
                (-11, [b""], False, "signal"),
                (-9, [b""], True, "timeout"),
                (-9, [b"x" * 5], False, "output_limit")):
            child = mock.MagicMock(pid=123, returncode=rc)
            if timeout:
                child.wait.side_effect = [subprocess.TimeoutExpired("poc", 20), None]
            spawn = mock.MagicMock()
            spawn.__enter__.return_value = child
            reader = mock.MagicMock()
            reader.__enter__.return_value.select.return_value = [(1, 1)]
            with mock.patch.object(run_poc.subprocess, "Popen", return_value=spawn) as popen, \
                    mock.patch.object(run_poc.selectors, "DefaultSelector", return_value=reader), \
                    mock.patch.object(run_poc.os, "read", side_effect=chunks), \
                    mock.patch.object(run_poc.os, "killpg", create=True) as kill, \
                    mock.patch.object(run_poc.signal, "SIGKILL", 9, create=True), \
                    mock.patch.object(run_poc, "MAX_OUTPUT", 4):
                result = run_poc.observe(["never-executed"])
            self.assertEqual(result["outcome"], expected)
            self.assertEqual(result["verdict"], "needs_validation")
            self.assertLessEqual(len(result["output"]), 4)
            self.assertEqual(popen.call_args.kwargs["env"], run_poc.ENV)
            self.assertTrue(popen.call_args.kwargs["start_new_session"])
            kill.assert_called_once()


if __name__ == "__main__":
    unittest.main()

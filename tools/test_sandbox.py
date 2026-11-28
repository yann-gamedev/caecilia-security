"""M5 preparation and runner logic only; no container, PoC or target execution."""
import copy
import hashlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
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
                            "collected_output_bytes=", "mode=1777", 'dd if="$OUT"', '"$@" >/dev/null'):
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

    def runtime_context(self):
        return {"schema": "caecilia.runtime/1", "target_id": "fixture", "run_id": "r1",
                "variant": "original", "target_sha256": "a" * 64, "poc_sha256": "b" * 64,
                "patch_sha256": "c" * 64, "test_case_id": "overflow-1",
                "expected": {"signal": "SIGSEGV"}}

    def wrapper_main(self, args, result):
        with mock.patch.object(run_poc.sys, "argv", ["run_poc.py", *args]), \
                mock.patch.object(run_poc, "observe", return_value=result) as observe, \
                mock.patch.object(run_poc, "verify_poc"), \
                mock.patch.object(run_poc.sys, "stdout", new_callable=io.StringIO) as stdout:
            rc = run_poc.main()
        return rc, json.loads(stdout.getvalue()), observe

    def test_runtime_context_poc_digest_is_checked(self):
        import hashlib
        with mock.patch.object(run_poc.Path, "is_file", return_value=True), \
                mock.patch.object(run_poc.Path, "stat", return_value=SimpleNamespace(st_size=3)), \
                mock.patch.object(run_poc.Path, "open", mock.mock_open(read_data=b"poc")):
            run_poc.verify_poc({"poc_sha256": hashlib.sha256(b"poc").hexdigest()})
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                run_poc.verify_poc({"poc_sha256": "a" * 64})

    def test_wrapper_default_output_and_poc_flags_unchanged(self):
        result = {"schema": "caecilia.sandbox-observation/1", "outcome": "exit",
                  "exit_code": 0, "signal": None, "output": "unchanged",
                  "elapsed_seconds": 1.0, "verdict": "needs_validation"}
        flags = ["--help", "--timeout", "7", "--", "--runtime-context", "poc-argument"]
        rc, output, observe = self.wrapper_main(flags, result)
        self.assertEqual(rc, 0)
        self.assertEqual(output, result)
        observe.assert_called_once_with(["/usr/bin/python3", "-I", "-B", "/poc/poc.py", *flags])

    def test_wrapper_emits_strict_runtime_log_from_context(self):
        from core.runtime import FIELDS, _log
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            path = root / "context.json"
            for outcome, code, sig, expected_code in (("exit", 0, None, 0),
                    ("signal", None, 11, 139), ("signal", None, 6, 134),
                    ("timeout", None, 9, 124), ("output_limit", None, 9, 125)):
                with self.subTest(outcome=outcome, signal=sig):
                    context = self.runtime_context()
                    path.write_text(json.dumps(context))
                    result = {"outcome": outcome, "exit_code": code, "signal": sig,
                              "output": "must not leak", "elapsed_seconds": 1.0}
                    # Entrypoint runs on Linux; Windows assigns different signal numbers.
                    signal_names = {6: "SIGABRT", 9: "SIGKILL", 11: "SIGSEGV"}
                    with mock.patch.object(run_poc, "INPUT_ROOT", root), \
                            mock.patch.object(run_poc.signal, "Signals",
                                side_effect=lambda number: SimpleNamespace(name=signal_names[number])):
                        rc, output, observe = self.wrapper_main(
                            ["--runtime-context", str(path), "--", "--poc-flag", "value"], result)
                    self.assertEqual(rc, expected_code)
                    self.assertEqual(set(output), FIELDS)
                    self.assertEqual({k: v for k, v in output.items() if k != "observation"}, context)
                    self.assertEqual(output["observation"]["completed"], outcome in ("exit", "signal"))
                    if outcome == "output_limit":
                        self.assertEqual(output["observation"]["outcome"], "infrastructure_error")
                    _log(json.dumps(output).encode(), "original", "fixture", "r1")
                    observe.assert_called_once_with(["/usr/bin/python3", "-I", "-B", "/poc/poc.py",
                                                     "--poc-flag", "value"])

    def test_wrapper_context_validation_fails_closed_before_observe(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            path = root / "context.json"
            context = self.runtime_context()
            bad = [b"bad", b"[]", b"[" * 2000, b"x" * (65536 + 1), b"\xff",
                   b'{"schema": 1, "schema": 2}']
            for key, value in (("extra", True), ("observation", {}), ("schema", "wrong"),
                    ("variant", "wrong"), ("target_id", "../bad"), ("run_id", 1),
                    ("test_case_id", ""), ("poc_sha256", "bad"), ("patch_sha256", True),
                    ("expected", {"signal": "SIGKILL"}), ("expected", {"exploit_exit_code": True}),
                    ("expected", {"exploit_exit_code": 2}), ("expected", {"exploit_exit_code": 64}),
                    ("expected", {"exploit_exit_code": 124}),
                    ("expected", {"exploit_exit_code": float("nan")})):
                bad.append(json.dumps({**copy.deepcopy(context), key: value}).encode())
            for raw in bad:
                with self.subTest(raw=raw[:40]):
                    path.write_bytes(raw)
                    with mock.patch.object(run_poc, "INPUT_ROOT", root):
                        rc, output, observe = self.wrapper_main(["--runtime-context", str(path)], {})
                    self.assertEqual(rc, 125)
                    self.assertEqual(output["outcome"], "runner_error")
                    observe.assert_not_called()
            for filename in (str(root), str(root.parent / "outside.json"), "relative.json"):
                with mock.patch.object(run_poc, "INPUT_ROOT", root):
                    rc, output, observe = self.wrapper_main(["--runtime-context", filename], {})
                self.assertEqual(rc, 125)
                observe.assert_not_called()
            rc, output, observe = self.wrapper_main(["--runtime-context"], {})
            self.assertEqual(rc, 125)
            self.assertEqual(output["outcome"], "runner_error")
            observe.assert_not_called()

    def test_wrapper_setup_failure_keeps_runner_error(self):
        with mock.patch.object(run_poc.sys, "argv", ["run_poc.py"]), \
                mock.patch.object(run_poc, "observe", side_effect=OSError("setup failed")), \
                mock.patch.object(run_poc.sys, "stdout", new_callable=io.StringIO) as stdout:
            self.assertEqual(run_poc.main(), 125)
        self.assertEqual(json.loads(stdout.getvalue()), {
            "outcome": "runner_error", "error": "setup failed", "verdict": "needs_validation"})

    def test_wrapper_context_bound_and_links(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            path = root / "context.json"
            raw = json.dumps(self.runtime_context()).encode()
            path.write_bytes(raw + b" " * (65536 - len(raw)))
            with mock.patch.object(run_poc, "INPUT_ROOT", root):
                self.assertEqual(run_poc.read_context(str(path)), self.runtime_context())
                context = self.runtime_context()
                context["expected"] = {"exploit_exit_code": 42}
                path.write_text(json.dumps(context))
                self.assertEqual(run_poc.read_context(str(path)), context)
                link = root / "link.json"
                try:
                    link.symlink_to(path)
                except OSError:
                    return
                with self.assertRaises(ValueError):
                    run_poc.read_context(str(link))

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

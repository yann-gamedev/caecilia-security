"""Orchestrator CLI checks: both phases run, envelopes merge, exit codes hold.

The orchestrator only shells out to the wrappers, so these tests assert the
snapshot contract, not analysis quality. Nothing is compiled or executed.

Run: python -B -m unittest tools.test_orchestrator -v
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "caecilia.py"


def run_cli(*args, timeout=120):
    return subprocess.run([sys.executable, "-B", str(CLI), *args],
                          capture_output=True, text=True, timeout=timeout,
                          check=False)


class OrchestratorTests(unittest.TestCase):
    def _workspace_with(self, scratch, target_id, fixture):
        workspace = Path(scratch) / "workspace"
        input_dir = workspace / target_id / "input"
        input_dir.mkdir(parents=True)
        (input_dir / fixture.name).write_bytes(fixture.read_bytes())
        return workspace, input_dir

    def test_analyze_directory_merges_both_envelopes(self):
        with tempfile.TemporaryDirectory(prefix="caecilia-cli-") as scratch:
            workspace, input_dir = self._workspace_with(
                scratch, "target-02-web-idor", ROOT / "tools" / "fixtures" / "server.js")
            result = run_cli("analyze", str(input_dir), "--workspace", str(workspace))
            self.assertEqual(result.returncode, 0, result.stderr)
            out = result.stdout
            self.assertIn("Security Posture Snapshot - target-02-web-idor", out)
            self.assertIn("triage       ok", out)
            self.assertIn("static_audit ok", out)
            self.assertIn("Findings (1)", out)
            self.assertIn("rule=generic-api-key", out)
            self.assertIn("Snapshot: ok - 2 tool run(s)", out)
            key = (ROOT / "tools" / "fixtures" / "server.js").read_text(
                encoding="utf-8").split('API_KEY = "', 1)[1].split('"', 1)[0]
            self.assertNotIn(key, out)
            reports = workspace / "target-02-web-idor" / "reports"
            for name in ("triage.json", "static_audit.json", "security_graph.json"):
                self.assertTrue((reports / name).is_file(), name)
            for name in ("triage.json", "static_audit.json"):
                envelope = json.loads((reports / name).read_text(encoding="utf-8"))
                self.assertEqual(len(envelope), 10)

    def test_multiple_artifacts_get_distinct_report_ids(self):
        with tempfile.TemporaryDirectory(prefix="caecilia-cli-") as scratch:
            workspace = Path(scratch) / "workspace"
            input_dir = workspace / "target-multi" / "input"
            input_dir.mkdir(parents=True)
            # Same stem, different extension: a stem-only id would collide and
            # the second envelope would overwrite the first.
            source = (ROOT / "tools" / "fixtures" / "vuln_app.c").read_bytes()
            for name in ("app.c", "app.txt"):
                (input_dir / name).write_bytes(source)
            result = run_cli("analyze", str(input_dir), "--workspace", str(workspace))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("triage of   2 file(s)", result.stdout)
            # Two triage runs plus one audit run.
            self.assertEqual(result.stdout.count("triage       ok"), 2)
            self.assertIn("target-multi-app.c", result.stdout)
            self.assertIn("target-multi-app.txt", result.stdout)
            for artifact_id in ("target-multi-app.c", "target-multi-app.txt"):
                self.assertTrue(
                    (workspace / artifact_id / "reports" / "triage.json").is_file(),
                    artifact_id)
            self.assertTrue(
                (workspace / "target-multi" / "reports" / "static_audit.json").is_file())

    def test_missing_target_and_empty_directory_are_invocation_errors(self):
        with tempfile.TemporaryDirectory(prefix="caecilia-cli-") as scratch:
            missing = run_cli("analyze", str(Path(scratch) / "nope"))
            self.assertEqual(missing.returncode, 2)
            self.assertIn("not found", missing.stderr)
            self.assertEqual(missing.stdout, "")

            empty = Path(scratch) / "empty"
            empty.mkdir()
            result = run_cli("analyze", str(empty), "--workspace", str(scratch))
            self.assertEqual(result.returncode, 2)
            self.assertIn("no regular files", result.stderr)

    def test_no_subcommand_exits_two(self):
        result = subprocess.run([sys.executable, "-B", str(CLI)],
                                capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage", result.stderr.lower())


if __name__ == "__main__":
    unittest.main()
"""Phase 1-4 dummy fixture handoff checks; never compile or execute target code.

Run: python -B -m unittest tools.test_e2e_workflow -v
"""
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ENVELOPE_FIELDS = {
    "tool", "phase", "target_id", "status", "summary", "metrics",
    "findings", "artifacts", "truncated", "next_suggestions",
}


class E2EWorkflowTests(unittest.TestCase):
    def _run(self, workspace, target_id, artifact, scan_dir):
        """Run both CLI adapters and assert the shared envelope contract."""
        envelopes = []
        for tool, target in (("triage", artifact), ("static_audit", scan_dir)):
            result = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).resolve().parents[1] / "tools" / f"{tool}.py"),
                 str(target), "--workspace", str(workspace), "--target-id", target_id],
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            envelope = json.loads(result.stdout)
            self.assertEqual(set(envelope), ENVELOPE_FIELDS)
            self.assertEqual(envelope["status"], "ok")
            self.assertLessEqual(len(envelope["metrics"]), 40)
            self.assertTrue(all(isinstance(value, (str, int, float, bool))
                                for value in envelope["metrics"].values()))
            self.assertTrue(all(len(finding) == 5 for finding in envelope["findings"]))
            for pointer in envelope["artifacts"].values():
                self.assertTrue((workspace / target_id / pointer).is_file())
            envelopes.append(envelope)
        return envelopes

    def test_c_source_handoff_and_documented_scanner_gap(self):
        root = Path(__file__).resolve().parents[1]
        fixture = root / "tools" / "fixtures" / "vuln_app.c"
        source = fixture.read_bytes()
        # Static fixture invariants, not an assertion that regex proves dataflow.
        self.assertIn(b"char name[16];", source)
        self.assertIn(b"strcpy(name, argv[1]);", source)
        self.assertIn(b"strcmp(argv[2], admin_password)", source)
        with tempfile.TemporaryDirectory(prefix="caecilia-e2e-") as scratch:
            workspace = Path(scratch) / "workspace"
            target_id = "target-01-c-overflow"
            input_dir = workspace / target_id / "input"
            input_dir.mkdir(parents=True)
            artifact = input_dir / "vuln_app.c"
            artifact.write_bytes(source)
            triage, audit = self._run(workspace, target_id, artifact, input_dir)
            self.assertEqual(triage["metrics"]["sha256"], hashlib.sha256(source).hexdigest())
            self.assertEqual(audit["metrics"]["hits_password_assignment"], 1)
            self.assertEqual(audit["metrics"]["source_signal_matches"], 0)
            reports = workspace / target_id / "reports"
            # Triage raw strings intentionally remain local sensitive evidence.
            for name in ("static_audit.raw", "static_audit.json", "security_graph.json",
                         "static_audit_remediation.json"):
                self.assertNotIn("SuperSecret123", (reports / name).read_text(encoding="utf-8"))
            self.assertIn("<redacted>", (reports / "static_audit.raw").read_text(encoding="utf-8"))
            graph = json.loads((reports / "security_graph.json").read_text(encoding="utf-8"))
            self.assertEqual(graph["nodes"], [])  # C is not in lexical source coverage.
            remediation = json.loads((reports / "static_audit_remediation.json").read_text(encoding="utf-8"))
            self.assertIn("password-assignment", json.dumps(remediation))
            self.assertEqual(artifact.read_bytes(), source)
        report = (root / "docs" / "E2E-C-OVERFLOW.md").read_text(encoding="utf-8")
        self.assertIn("CWE-121", report)
        self.assertIn("CWE-798", report)
        self.assertIn("Phase 3", report)
        self.assertIn("Phase 4", report)
        self.assertNotIn("SuperSecret123", report)

    def test_web_idor_fixture_static_handoff(self):
        root = Path(__file__).resolve().parents[1]
        fixture = root / "tools" / "fixtures" / "server.js"
        source = fixture.read_bytes()
        self.assertIn(b"app.get('/api/users/:id'", source)
        self.assertIn(b"users[req.params.id]", source)
        key = re.search(rb'API_KEY = "([^"]+)"', source).group(1)
        with tempfile.TemporaryDirectory(prefix="caecilia-e2e-") as scratch:
            workspace = Path(scratch) / "workspace"
            target_id = "target-02-web-idor"
            input_dir = workspace / target_id / "input"
            input_dir.mkdir(parents=True)
            artifact = input_dir / "server.js"
            artifact.write_bytes(source)
            triage, audit = self._run(workspace, target_id, artifact, input_dir)
            self.assertEqual(triage["metrics"]["sha256"], hashlib.sha256(source).hexdigest())
            self.assertEqual(audit["metrics"]["hits_generic_api_key"], 1)
            self.assertEqual(audit["metrics"]["source_signal_matches"], 5)
            self.assertEqual(audit["metrics"]["graph_nodes"], 5)
            self.assertEqual(audit["metrics"]["graph_edges"], 6)
            reports = workspace / target_id / "reports"
            # JS text is covered by the lexical graph, but the graph is co-occurrence only.
            for name in ("static_audit.raw", "static_audit.json", "security_graph.json",
                         "static_audit_remediation.json"):
                text = (reports / name).read_text(encoding="utf-8")
                self.assertNotIn(key.decode(), text)
            graph = json.loads((reports / "security_graph.json").read_text(encoding="utf-8"))
            self.assertTrue(graph["nodes"])
            self.assertEqual(
                {(node["rule"], node["role"]) for node in graph["nodes"]},
                {("authorization-call", "control_candidate"),
                 ("request-input", "trust_source_candidate")},
            )
            self.assertTrue(all(edge["proven_taint"] is False for edge in graph["edges"]))
            remediation = json.loads((reports / "static_audit_remediation.json").read_text(encoding="utf-8"))
            self.assertIn("generic-api-key", json.dumps(remediation))
            self.assertEqual(artifact.read_bytes(), source)
        report = (root / "docs" / "E2E-WEB-IDOR.md").read_text(encoding="utf-8")
        self.assertIn("CWE-639", report)
        self.assertIn("CWE-798", report)
        self.assertIn("Phase 3", report)
        self.assertNotIn(key.decode(), report)

    def test_crash_probe_records_a_non_crashing_case_without_a_target_build(self):
        """Probe plumbing only: a wrong-size input must not be reported as a crash."""
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix="caecilia-poc-") as scratch:
            out = Path(scratch) / "poc_result.json"
            result = subprocess.run(
                [sys.executable, "-B", str(root / "tools" / "fixtures" / "crash_test.py"),
                 sys.executable, "--primary-bytes", "4", "--timeout", "15", "--out", str(out)],
                capture_output=True, text=True, timeout=60, check=False,
            )
            self.assertEqual(result.returncode, 1, result.stderr)  # 1 == no fault observed
            record = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(record["finding"], "CWE-121")
            self.assertEqual(record["primary_case"]["input_bytes"], 4)
            self.assertIn(record["primary_case"]["verdict"], {"exited", "launch_error", "timeout"})
            self.assertFalse(record["crash_observed"])
            self.assertIsNone(record["first_crashing_input_bytes"])
            self.assertEqual(record["status"], "needs_validation")
            self.assertTrue(record["artifact_unchanged"])


if __name__ == "__main__":
    unittest.main()
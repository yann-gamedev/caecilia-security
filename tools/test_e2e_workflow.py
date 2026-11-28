"""Phase 1-3 dummy-C handoff checks; never compile or execute target code.

Run: python -B -m unittest tools.test_e2e_workflow -v
"""
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class E2EWorkflowTests(unittest.TestCase):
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
            envelopes = []
            for tool, target in (("triage", artifact), ("static_audit", input_dir)):
                result = subprocess.run(
                    [sys.executable, "-B", str(root / "tools" / f"{tool}.py"),
                     str(target), "--workspace", str(workspace), "--target-id", target_id],
                    capture_output=True, text=True, timeout=30, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                envelope = json.loads(result.stdout)
                self.assertEqual(set(envelope), {
                    "tool", "phase", "target_id", "status", "summary", "metrics",
                    "findings", "artifacts", "truncated", "next_suggestions",
                })
                self.assertEqual(envelope["status"], "ok")
                self.assertLessEqual(len(envelope["metrics"]), 40)
                self.assertTrue(all(isinstance(value, (str, int, float, bool))
                                    for value in envelope["metrics"].values()))
                self.assertTrue(all(len(finding) == 5 for finding in envelope["findings"]))
                for pointer in envelope["artifacts"].values():
                    self.assertTrue((workspace / target_id / pointer).is_file())
                envelopes.append(envelope)
            triage, audit = envelopes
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
        self.assertNotIn("SuperSecret123", report)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Offline stdlib checks: python -m unittest tools.test_static_audit -v."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    from . import static_audit as audit
except ImportError:
    import static_audit as audit


class StaticAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "extracted"
        self.source.mkdir()
        self.workspace = self.root / "workspace"

    def put(self, name, text):
        path = self.source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def scan(self, **kwargs):
        tool = audit.StaticAuditTool(self.source, workspace=self.workspace, target_id="fixture", **kwargs)
        envelope = tool.run()
        tool.write_structured(envelope)
        return tool, envelope

    def graph(self, tool):
        return json.loads((tool.reports_dir / "security_graph.json").read_text(encoding="utf-8"))

    def test_existing_eight_rules_envelope_and_redaction(self):
        secrets = ["AKIA" + "Q" * 16, "ghp_" + "Z" * 36,
                   "eyJ" + "Y" * 12 + "." + "Z" * 12 + "." + "W" * 12,
                   "hunter2", "not-a-real-api-value", "dbpassword"]
        self.put("app.py", "\n".join([
            'aws = "' + secrets[0] + '"', 'gh = "' + secrets[1] + '"',
            "-----BEGIN PRIVATE KEY-----", 'jwt = "' + secrets[2] + '"',
            'password = "hunter2"', 'api_key = "not-a-real-api-value"',
            'db = "postgres://user:dbpassword@host/db"',
            'url = "http://127.0.0.1/private"',
            'value = req.body; subprocess.run(value); validate(value)',
        ]))
        tool, envelope = self.scan()
        self.assertEqual(len(envelope.to_dict()), 10)
        self.assertEqual(envelope.phase, "analyze")
        self.assertEqual(envelope.metrics["rules_total"], 8)
        self.assertEqual(envelope.metrics["hits_total"], 8)
        self.assertEqual(envelope.metrics["hits_critical"], 3)
        self.assertEqual(envelope.metrics["hits_high"], 2)
        self.assertEqual(envelope.findings[0].confidence, 0.35)
        for artifact in tool.reports_dir.iterdir():
            content = artifact.read_text(encoding="utf-8")
            for secret in secrets:
                self.assertNotIn(secret, content, artifact.name)
        self.assertTrue(all("severity" not in node for node in self.graph(tool)["nodes"]))

    def test_graph_observed_only_deterministic_same_file_pairs(self):
        self.put("b.py", "fetch(url)\n")
        self.put("a.py", "value = req.body\nsubprocess.run(value)\nvalidate(value)\n")
        tool, envelope = self.scan()
        first = self.graph(tool)
        tool, _ = self.scan()
        self.assertEqual(first, self.graph(tool))
        self.assertEqual(envelope.findings, [])
        self.assertEqual(len(first["nodes"]), 4)
        self.assertEqual(len(first["edges"]), 3)
        by_id = {node["id"]: node for node in first["nodes"]}
        for edge in first["edges"]:
            self.assertEqual(edge["relationship"], "file_level_co_occurrence")
            self.assertFalse(edge["proven_taint"])
            self.assertFalse(edge["proven_reachability"])
            self.assertEqual(by_id[edge["source"]]["locator"]["path"], by_id[edge["target"]]["locator"]["path"])
        self.assertEqual(first["nodes"][0]["locator"], {"path": "a.py", "line": 1, "column": 9})
        self.assertTrue(all(not node["confirmed"] for node in first["nodes"]))

    def test_node_edge_and_byte_bounds(self):
        self.put("many.py", "req.body; subprocess.run(x); validate(x)\n" * 150)
        tool, envelope = self.scan(max_graph_nodes=5, max_graph_edges=2)
        graph = self.graph(tool)
        self.assertEqual(len(graph["nodes"]), 5)
        self.assertEqual(len(graph["edges"]), 2)
        self.assertGreater(graph["dropped_nodes"], 0)
        self.assertGreater(graph["dropped_edges"], 0)
        self.assertTrue(graph["truncated"])
        self.assertTrue(envelope.truncated)
        for name in ("security_graph.json", "static_audit_remediation.json"):
            self.assertLessEqual((tool.reports_dir / name).stat().st_size, audit.MAX_AUX_BYTES)
        tool, _ = self.scan(max_graph_nodes=10**8, max_graph_edges=10**8)
        self.assertEqual(tool.max_graph_nodes, audit.MAX_GRAPH_NODES)
        self.assertEqual(tool.max_graph_edges, audit.MAX_GRAPH_EDGES)
        self.assertLessEqual((tool.reports_dir / "security_graph.json").stat().st_size, audit.MAX_AUX_BYTES)

    def test_worst_case_locator_size_stays_bounded(self):
        nodes = [{"id": f"N-{i:04d}", "rule": "authorization-call", "role": "trust_source_candidate",
                  "locator": {"path": "\\" * 160, "line": 9999999999, "column": 200000},
                  "evidence": "lexical_match_only", "confirmed": False}
                 for i in range(audit.MAX_GRAPH_NODES)]
        edges = [{"source": "N-0000", "target": "N-0001", "relationship": "file_level_co_occurrence",
                  "proven_taint": False, "proven_reachability": False} for _ in range(audit.MAX_GRAPH_EDGES)]
        self.assertLessEqual(len(audit.bounded_json({"nodes": nodes, "edges": edges}).encode()), audit.MAX_AUX_BYTES)

    def test_file_symlink_skipped(self):
        outside = self.root / "outside.py"
        outside.write_text('password = "do-not-scan"; req.body\n', encoding="utf-8")
        link = self.source / "link.py"
        try:
            link.symlink_to(outside)
        except OSError:
            # Windows without symlink privilege: exercise the same no-read branch.
            link.write_text(outside.read_text(encoding="utf-8"), encoding="utf-8")
            original = Path.is_symlink
            with patch.object(Path, "is_symlink", lambda path: path == link or original(path)):
                tool, envelope = self.scan()
        else:
            tool, envelope = self.scan()
        self.assertEqual(envelope.metrics["files_skipped_symlink"], 1)
        self.assertEqual(envelope.metrics["files_scanned"], 0)
        self.assertEqual(self.graph(tool)["nodes"], [])
        self.assertEqual(envelope.findings, [])

    def test_skips_and_file_cap(self):
        self.put("reports/hidden.py", "req.body\n")
        self.put("node_modules/hidden.py", "req.body\n")
        (self.source / "a.bin").write_bytes(b"\x00req.body")
        self.put("b.py", "req.body\n")
        self.put("c.py", "fetch(url)\n")
        self.put("z.py", "x" * 100)
        tool, envelope = self.scan(max_file_bytes=50)
        self.assertEqual(envelope.metrics["files_scanned"], 2)
        self.assertEqual(envelope.metrics["files_skipped_binary"], 1)
        self.assertEqual(envelope.metrics["files_skipped_large"], 1)
        self.assertEqual(len(self.graph(tool)["nodes"]), 2)
        tool, envelope = self.scan(max_files=1)
        self.assertTrue(envelope.truncated)
        self.assertTrue(self.graph(tool)["scan_truncation"]["files"])

    def test_line_and_output_caps_disclosed(self):
        self.put("a.py", "x" * (audit.MAX_LINE_SCAN + 1) + "req.body\n" + 'password = "dummy-value"\n' * 10)
        with patch.object(audit, "MAX_RETAINED_HITS", 2):
            tool, envelope = self.scan(max_hits=1)
            self.assertTrue(envelope.truncated)
            self.assertTrue(self.graph(tool)["scan_truncation"]["rule_hits"])
            self.assertTrue(envelope.metrics["line_scan_truncated"])
            tool, envelope = self.scan()
            self.assertTrue(envelope.metrics["output_truncated"])
            self.assertEqual(len(envelope.findings), 2)
            self.assertLessEqual(tool.raw_path.stat().st_size, audit.MAX_RAW_BYTES)

    def test_truncated_line_never_emits_partial_credential(self):
        self.put("long.py", 'url = "http://localhost"; password = "hunter2 ' + 'x' * audit.MAX_LINE_SCAN + '"\n')
        tool, envelope = self.scan()
        self.assertTrue(envelope.metrics["line_scan_truncated"])
        self.assertEqual(envelope.metrics["hits_internal_url"], 1)
        self.assertTrue(envelope.findings)
        self.assertNotIn("hunter2", envelope.to_json())
        for artifact in tool.reports_dir.iterdir():
            self.assertNotIn("hunter2", artifact.read_text(encoding="utf-8"), artifact.name)

    def test_control_character_locators_stay_within_graph_byte_budget(self):
        name = '\x7f' * 140 + '.py'
        self.put(name, 'req.body; subprocess.run(x); validate(x)\n' * 86)
        tool, envelope = self.scan()
        graph = self.graph(tool)
        self.assertEqual(len(graph["nodes"]), audit.MAX_GRAPH_NODES)
        self.assertEqual(len(graph["edges"]), audit.MAX_GRAPH_EDGES)
        self.assertTrue(envelope.truncated)
        self.assertLessEqual((tool.reports_dir / "security_graph.json").stat().st_size, audit.MAX_AUX_BYTES)
        for node in graph["nodes"]:
            self.assertLessEqual(len(node["locator"]["path"]), 160)
            self.assertTrue(all(32 <= ord(char) < 127 for char in node["locator"]["path"]))
        self.assertNotEqual(audit.safe_location(name), audit.safe_location('other.py'))

    def test_remediation_has_every_rule_and_no_patch(self):
        path = self.put("app.py", "value = req.body\nfetch(value)\n")
        before = path.read_bytes()
        tool, _ = self.scan()
        guidance = json.loads((tool.reports_dir / "static_audit_remediation.json").read_text(encoding="utf-8"))
        self.assertEqual(guidance["phase"], "improve")
        self.assertEqual(len(guidance["rules"]), len(audit.RULE_DEFS) + len(audit.SOURCE_RULE_DEFS))
        for rule in guidance["rules"]:
            for key in ("invariant", "smallest_source_fix", "negative_test", "regression_test", "locator_ref"):
                self.assertTrue(rule[key])
            self.assertTrue(rule["requires_manual_validation"])
        self.assertEqual(path.read_bytes(), before)

    def test_empty_tree_no_invented_nodes_and_refusal(self):
        tool, envelope = self.scan()
        self.assertEqual(self.graph(tool)["nodes"], [])
        self.assertEqual(self.graph(tool)["edges"], [])
        self.assertEqual(envelope.status, "ok")
        refused = audit.StaticAuditTool(self.root / "missing", workspace=self.workspace)
        self.assertEqual(refused.run().status, "error")
        self.assertEqual(refused._exit_code, 3)

    def test_redacted_path_locator_and_no_execution(self):
        secret = "AKIA" + "K" * 16
        marker = self.root / "must-not-exist"
        self.put(secret + ".py", f"from pathlib import Path\nPath({str(marker)!r}).touch()\nvalue = req.body\npassword = 'hunter2'\n")
        tool, _ = self.scan()
        self.assertFalse(marker.exists())
        node = self.graph(tool)["nodes"][0]
        self.assertNotIn(secret, node["locator"]["path"])
        self.assertIn("~", node["locator"]["path"])
        for artifact in tool.reports_dir.iterdir():
            self.assertNotIn(secret, artifact.read_text(encoding="utf-8"))
        self.assertNotEqual(audit.safe_location("a\nb.py"), audit.safe_location("ab.py"))

    def test_execute_stdout_ten_fields(self):
        tool = audit.StaticAuditTool(self.source, workspace=self.workspace)
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            self.assertEqual(tool.execute(), 0)
        envelope = json.loads(stream.getvalue())
        self.assertEqual(len(envelope), 10)
        self.assertTrue(tool.structured_path.is_file())


if __name__ == "__main__":
    unittest.main()

"""Synthetic runtime-ingestion checks; no Docker, subprocesses or target execution.

Run: python -B -m unittest tools.test_runtime -v
"""
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from core.runtime import MAX_LOG_BYTES, SCHEMA, submit
from core.workflow import RunLedger


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="caecilia-runtime-")
        self.addCleanup(self.scratch.cleanup)
        self.workspace = Path(self.scratch.name)
        self.target_id = "fixture"
        with RunLedger(self.workspace, self.target_id) as ledger:
            self.run_id = ledger.run["run_id"]
            self.run_dir = ledger.workspace
            ledger.run["run_mode"] = "live"
            for phase, tool in (("dissect", "triage"), ("analyze", "static_audit")):
                ledger.start(phase)
                ledger.finish(phase, [{"tool": tool, "exit_code": 0, "error": None,
                    "envelope": {"status": "ok", "target_id": self.target_id, "metrics": {}}}])
        self.root = self.run_dir / self.target_id
        (self.root / "reports").mkdir(parents=True)
        self.triage = self.root / "reports/triage.json"
        self.triage.write_text(json.dumps({"tool": "triage", "phase": "dissect",
            "status": "ok", "target_id": self.target_id,
            "metrics": {"sha256": sha(b"original target"), "size_bytes": 15}}))
        for name, content in (("report.md", b"analyst assertion"), ("patch.txt", b"patch"),
                              ("poc.py", b"raise RuntimeError('never execute')")):
            (self.workspace / name).write_bytes(content)
        with RunLedger(self.workspace, self.target_id, self.run_id) as ledger:
            ledger.submit("improve", {"report": self.workspace / "report.md",
                                      "patch": self.workspace / "patch.txt"})
        with RunLedger(self.workspace, self.target_id, self.run_id) as ledger:
            ledger.submit("test", {"poc": self.workspace / "poc.py"}, "disproved")
        self.ledger_path = self.workspace / self.target_id / "ledger.json"
        common = {"schema": SCHEMA, "target_id": self.target_id, "run_id": self.run_id,
                  "poc_sha256": sha((self.workspace / "poc.py").read_bytes()),
                  "patch_sha256": sha(b"patch"), "test_case_id": "overflow-1",
                  "expected": {"signal": "SIGSEGV"}}
        self.original = {**copy.deepcopy(common), "variant": "original",
                         "target_sha256": sha(b"original target"),
                         "observation": {"outcome": "signal", "exit_code": None,
                                         "signal": "SIGSEGV", "completed": True}}
        self.patched = {**copy.deepcopy(common), "variant": "patched",
                        "target_sha256": sha(b"patched target"),
                        "observation": {"outcome": "exit", "exit_code": 0,
                                        "signal": None, "completed": True}}
        self.original_path = self.workspace / "original.json"
        self.patched_path = self.workspace / "patched.json"

    def run_record(self):
        return json.loads(self.ledger_path.read_text())["runs"][0]

    def change_run(self, callback):
        data = json.loads(self.ledger_path.read_text())
        callback(data["runs"][0])
        self.ledger_path.write_text(json.dumps(data))

    def ingest(self):
        self.original_path.write_text(json.dumps(self.original))
        self.patched_path.write_text(json.dumps(self.patched))
        return submit(self.workspace, self.target_id, self.run_id,
                      self.original_path, self.patched_path)

    def reject(self):
        before = self.ledger_path.read_bytes()
        with self.assertRaises(ValueError):
            self.ingest()
        self.assertEqual(self.ledger_path.read_bytes(), before)
        self.assertFalse((self.workspace / self.target_id / ".analyze.lock").exists())

    def test_live_pair_archives_exact_raw_and_preserves_assertions(self):
        before = self.run_record()
        entry = self.ingest()
        self.assertEqual(entry["verification_status"], "verified")
        self.assertTrue(entry["differential_satisfied"])
        self.assertEqual(entry["evidence_source"], "analyst_runtime_logs")
        self.assertFalse(entry["executed_by_cli"])
        run = self.run_record()
        self.assertEqual(run["phases"], before["phases"])
        self.assertEqual(run["state"], "test_complete")
        self.assertEqual(run["phases"][-1]["verdict"], "disproved")
        self.assertEqual(run["finished_utc"], before["finished_utc"])
        self.assertEqual(run["runtime_submissions"], [entry])
        archived = {}
        for variant, source in (("original", self.original_path), ("patched", self.patched_path)):
            pointer = entry["artifacts"][variant]
            archived[variant] = (self.root / pointer["ref"]).read_bytes()
            self.assertEqual(archived[variant], source.read_bytes())
            self.assertEqual(pointer["size_bytes"], len(archived[variant]))
            self.assertEqual(pointer["sha256"], sha(archived[variant]))
        self.original["observation"]["signal"] = "SIGABRT"
        second = self.ingest()
        self.assertEqual(second["verification_status"], "needs_validation")
        self.assertEqual(len(self.run_record()["runtime_submissions"]), 2)
        self.assertNotEqual(entry["submission_id"], second["submission_id"])
        for variant, content in archived.items():
            self.assertEqual((self.root / entry["artifacts"][variant]["ref"]).read_bytes(), content)

    def test_cli_ingestion_uses_selected_run(self):
        import caecilia
        import contextlib
        import io
        self.original_path.write_text(json.dumps(self.original))
        self.patched_path.write_text(json.dumps(self.patched))
        args = ["submit-runtime", self.target_id, "--run", self.run_id,
                "--workspace", str(self.workspace), "--original-log", str(self.original_path),
                "--patched-log", str(self.patched_path)]
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(caecilia.main(args), 0)
        self.assertEqual(json.loads(output.getvalue())["verification_status"], "verified")
        args[3] = "missing"
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(caecilia.main(args), 2)

    def test_mock_and_legacy_cannot_verify(self):
        for mode in ("mock", None):
            with self.subTest(mode=mode):
                self.change_run(lambda run: run.pop("run_mode", None) if mode is None
                                else run.update(run_mode=mode))
                entry = self.ingest()
                self.assertTrue(entry["differential_satisfied"])
                self.assertEqual(entry["verification_status"], "needs_validation")

    def test_explicit_exit_and_abort_oracles(self):
        self.original["expected"] = self.patched["expected"] = {"exploit_exit_code": 42}
        self.original["observation"] = {"outcome": "exit", "exit_code": 42,
                                        "signal": None, "completed": True}
        self.assertEqual(self.ingest()["verification_status"], "verified")
        self.original["expected"] = self.patched["expected"] = {"signal": "SIGABRT"}
        self.original["observation"] = {"outcome": "signal", "exit_code": None,
                                        "signal": "SIGABRT", "completed": True}
        self.assertEqual(self.ingest()["verification_status"], "verified")

    def test_valid_schema_bad_differential_remains_unverified(self):
        cases = [
            ("original", {"outcome": "exit", "exit_code": 0, "signal": None, "completed": True}),
            ("original", {"outcome": "signal", "exit_code": None, "signal": "SIGKILL", "completed": True}),
            ("original", {"outcome": "exit", "exit_code": 137, "signal": None, "completed": True}),
            ("original", {"outcome": "timeout", "exit_code": None, "signal": None, "completed": False}),
            ("original", {"outcome": "infrastructure_error", "exit_code": 125, "signal": None, "completed": False}),
            ("patched", {"outcome": "exit", "exit_code": 1, "signal": None, "completed": True}),
            ("patched", {"outcome": "timeout", "exit_code": None, "signal": None, "completed": False}),
        ]
        original, patched = copy.deepcopy(self.original), copy.deepcopy(self.patched)
        for variant, observed in cases:
            with self.subTest(variant=variant, observed=observed):
                self.original, self.patched = copy.deepcopy(original), copy.deepcopy(patched)
                getattr(self, variant)["observation"] = observed
                self.assertEqual(self.ingest()["verification_status"], "needs_validation")

    def test_identity_and_hash_mismatches_rejected(self):
        original, patched = copy.deepcopy(self.original), copy.deepcopy(self.patched)
        for field, value in (("target_id", "other"), ("run_id", "other"),
                             ("variant", "original"), ("test_case_id", "other"),
                             ("expected", {"signal": "SIGABRT"}),
                             ("poc_sha256", "0" * 64), ("patch_sha256", "0" * 64),
                             ("target_sha256", self.original["target_sha256"])):
            with self.subTest(field=field):
                self.original, self.patched = copy.deepcopy(original), copy.deepcopy(patched)
                self.patched[field] = value
                self.reject()
        self.original, self.patched = original, patched
        self.original["target_sha256"] = "0" * 64
        self.reject()

    def test_archived_artifact_hash_and_size_crosschecked(self):
        for phase, role in ((2, "patch"), (3, "poc")):
            pointer = self.run_record()["phases"][phase]["artifacts"][role]
            path = self.root / pointer["ref"]
            raw = path.read_bytes()
            path.write_bytes(b"X" * len(raw))
            self.reject()
            path.write_bytes(raw)
            self.change_run(lambda run: run["phases"][phase]["artifacts"][role].update(
                size_bytes=len(raw) + 1))
            self.reject()
            self.change_run(lambda run: run["phases"][phase]["artifacts"][role].update(
                size_bytes=len(raw)))

    def test_strict_fields_numbers_and_oracles(self):
        original = copy.deepcopy(self.original)
        for code in (True, False, "1", 1.0, float("nan"), float("inf"), -1, 256):
            with self.subTest(code=code):
                self.original = copy.deepcopy(original)
                self.original["observation"] = {"outcome": "exit", "exit_code": code,
                                                "signal": None, "completed": True}
                self.reject()
        for expected in ({}, {"signal": "SIGKILL"}, {"exploit_exit_code": 2},
                         {"exploit_exit_code": 64}, {"exploit_exit_code": 78},
                         {"exploit_exit_code": 124}, {"exploit_exit_code": 125},
                         {"exploit_exit_code": 126}, {"exploit_exit_code": 127},
                         {"exploit_exit_code": 137}, {"exploit_exit_code": True},
                         {"exploit_exit_code": 42.0}, {"confirmed": True}):
            with self.subTest(expected=expected):
                self.original = copy.deepcopy(original)
                self.original["expected"] = expected
                self.reject()
        self.original = copy.deepcopy(original)
        self.original["confirmed"] = True
        self.reject()
        self.original = copy.deepcopy(original)
        self.original["observation"]["completed"] = 1
        self.reject()
        self.original = copy.deepcopy(original)
        self.original["observation"]["exit_code"] = 139
        self.reject()

    def test_bad_json_size_regular_files_and_links(self):
        self.ingest()
        ledger = self.ledger_path.read_bytes()
        valid = self.original_path.read_bytes()
        for raw in (b"not json", b"[]", b"\xff", b"[" * 2000,
                    valid.replace(b'"schema":', b'"schema": "duplicate", "schema":'),
                    b" " * (MAX_LOG_BYTES + 1)):
            with self.subTest(raw=raw[:30]):
                self.original_path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    submit(self.workspace, self.target_id, self.run_id,
                           self.original_path, self.patched_path)
                self.assertEqual(self.ledger_path.read_bytes(), ledger)
        self.original_path.write_bytes(valid + b" " * (MAX_LOG_BYTES - len(valid)))
        self.assertEqual(submit(self.workspace, self.target_id, self.run_id,
                               self.original_path, self.patched_path)["verification_status"], "verified")
        with self.assertRaises(ValueError):
            submit(self.workspace, self.target_id, self.run_id, self.workspace, self.patched_path)
        link = self.workspace / "link.json"
        try:
            link.symlink_to(self.original_path)
        except OSError:
            return  # Windows may require developer mode or symlink privilege.
        with self.assertRaises(ValueError):
            submit(self.workspace, self.target_id, self.run_id, link, self.patched_path)

    def test_phase1_identity_and_hash_required(self):
        raw = self.triage.read_text()
        value = json.loads(raw)
        for changes in ({"target_id": "other"}, {"phase": "analyze"},
                        {"metrics": {"sha256": "0" * 64, "size_bytes": 15}}):
            with self.subTest(changes=changes):
                self.triage.write_text(json.dumps({**value, **changes}))
                self.reject()
        self.triage.write_text(raw)

    def test_malformed_observations_rejected(self):
        valid = copy.deepcopy(self.original["observation"])
        for changes in ({"completed": False}, {"outcome": "confirmed"},
                        {"signal": 11}, {"exit_code": -11}, {"extra": True}):
            with self.subTest(changes=changes):
                self.original["observation"] = {**valid, **changes}
                self.reject()
        self.original["observation"] = valid
        self.patched["observation"]["signal"] = "SIGSEGV"
        self.reject()

    def test_gate_and_lock(self):
        self.change_run(lambda run: run.update(state="improve_complete"))
        self.reject()
        self.change_run(lambda run: run.update(state="test_complete"))
        lock = self.workspace / self.target_id / ".analyze.lock"
        lock.write_bytes(b"")
        try:
            with self.assertRaises(FileExistsError):
                self.ingest()
        finally:
            lock.unlink()


if __name__ == "__main__":
    unittest.main()

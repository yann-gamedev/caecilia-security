"""Ingest analyst-authored differential logs; never execute targets or attest execution."""
import hashlib
import json
import os
import re
import stat
import uuid
from pathlib import Path

from core.workflow import RunLedger, contained, read_json, utc_now
from tools.base import normalize_target_id

MAX_LOG_BYTES = 64 * 1024
MAX_ARTIFACT_BYTES = 4 * 1024 * 1024
SCHEMA = "caecilia.runtime/1"
# Shell misuse and BSD sysexits are infrastructure-ambiguous, not exploit oracles.
INFRASTRUCTURE_CODES = {2, *range(64, 79)}
FIELDS = {"schema", "target_id", "run_id", "variant", "target_sha256", "poc_sha256",
          "patch_sha256", "test_case_id", "expected", "observation"}


def _read_regular(path, cap):
    path = Path(path).absolute()
    path = contained(path.parent, path.name)
    # Also reject Windows reparse points on Python versions without is_junction().
    for entry in (path, *path.parents):
        info = entry.lstat()
        if getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("reparse-point evidence paths are forbidden")
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("evidence must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= cap:
            raise ValueError(f"evidence must contain 1 to {cap} bytes")
        raw = handle.read(cap + 1)
    if not raw or len(raw) > cap:
        raise ValueError(f"evidence exceeds {cap}-byte budget")
    return raw


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _constant(value):
    raise ValueError("non-finite JSON number")


def _hash(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _log(raw, variant, target_id, run_id):
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                           parse_constant=_constant)
    except (UnicodeError, RecursionError) as error:
        raise ValueError("invalid runtime JSON") from error
    if not isinstance(value, dict) or set(value) != FIELDS:
        raise ValueError("invalid runtime log fields")
    if (value["schema"] != SCHEMA or value["variant"] != variant
            or value["target_id"] != target_id or value["run_id"] != run_id):
        raise ValueError("runtime log identity mismatch")
    if not all(_hash(value[key]) for key in ("target_sha256", "poc_sha256", "patch_sha256")):
        raise ValueError("runtime hashes must be lowercase SHA-256")
    if not isinstance(value["test_case_id"], str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", value["test_case_id"]):
        raise ValueError("invalid test_case_id")
    expected = value["expected"]
    if not isinstance(expected, dict):
        raise ValueError("expected must be an explicit signal or exploit exit oracle")
    if set(expected) == {"signal"}:
        if expected["signal"] not in ("SIGSEGV", "SIGABRT"):
            raise ValueError("unsupported expected signal")
    elif set(expected) == {"exploit_exit_code"}:
        code = expected["exploit_exit_code"]
        if type(code) is not int or not 1 <= code <= 123 or code in INFRASTRUCTURE_CODES:
            raise ValueError("expected exploit exit code is ambiguous or invalid")
    else:
        raise ValueError("expected must contain exactly one supported oracle")
    observed = value["observation"]
    if not isinstance(observed, dict) or set(observed) != {
            "outcome", "exit_code", "signal", "completed"}:
        raise ValueError("invalid observation fields")
    code, signal = observed["exit_code"], observed["signal"]
    if code is not None and (type(code) is not int or not 0 <= code <= 255):
        raise ValueError("exit_code must be null or an integer from 0 to 255")
    if signal is not None and (not isinstance(signal, str)
                              or not re.fullmatch(r"SIG[A-Z0-9]{1,16}", signal)):
        raise ValueError("invalid signal name")
    if type(observed["completed"]) is not bool:
        raise ValueError("completed must be boolean")
    outcome = observed["outcome"]
    if outcome == "exit":
        valid = code is not None and signal is None and observed["completed"]
    elif outcome == "signal":
        valid = code is None and signal is not None and observed["completed"]
    elif outcome in ("timeout", "infrastructure_error"):
        valid = not observed["completed"]
    else:
        valid = False
    if not valid:
        raise ValueError("inconsistent or unsupported observation")
    return value


def _artifact(root, pointer):
    if (not isinstance(pointer, dict) or not _hash(pointer.get("sha256"))
            or type(pointer.get("size_bytes")) is not int):
        raise ValueError("invalid archived artifact pointer")
    raw = _read_regular(contained(root, pointer["ref"]), MAX_ARTIFACT_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    if len(raw) != pointer["size_bytes"] or digest != pointer["sha256"]:
        raise ValueError("archived artifact size/hash mismatch")
    return digest


def _triage(ledger, original_hash):
    tools = ledger.run["phases"][0].get("tools", [])
    if not tools or len(tools) > 10:
        raise ValueError("missing or excessive Phase 1 tools")
    matches = []
    for tool in tools:
        if (tool.get("tool") != "triage" or tool.get("status") != "ok"
                or tool.get("exit_code") != 0 or tool.get("error")):
            raise ValueError("Phase 1 triage did not succeed")
        ref = f"{tool['target_id']}/reports/triage.json"
        path = contained(ledger.workspace, ref)
        _read_regular(path, 1024 * 1024)
        value = read_json(path)
        if (not isinstance(value, dict) or value.get("target_id") != tool["target_id"]
                or value.get("tool") != "triage" or value.get("phase") != "dissect"
                or value.get("status") != "ok" or not isinstance(value.get("metrics"), dict)):
            raise ValueError("invalid Phase 1 triage identity")
        metrics = value["metrics"]
        if (not _hash(metrics.get("sha256")) or type(metrics.get("size_bytes")) is not int
                or metrics["size_bytes"] < 0):
            raise ValueError("invalid Phase 1 target identity")
        if metrics["sha256"] == original_hash:
            matches.append(ref)
    if len(matches) != 1:
        raise ValueError("original target hash must match exactly one Phase 1 triage artifact")
    return matches[0]


def differential_satisfied(original, patched):
    expected, before, after = original["expected"], original["observation"], patched["observation"]
    triggered = before["completed"] and (
        before["outcome"] == "signal" and before["signal"] == expected.get("signal")
        or before["outcome"] == "exit" and before["exit_code"] == expected.get("exploit_exit_code"))
    return bool(triggered and after == {
        "outcome": "exit", "exit_code": 0, "signal": None, "completed": True})


def evaluate(ledger, original, patched):
    root, phases = contained(ledger.workspace, ledger.target_id), ledger.run["phases"]
    hashes = {"poc_sha256": _artifact(root, phases[3]["artifacts"]["poc"]),
              "patch_sha256": _artifact(root, phases[2]["artifacts"]["patch"])}
    for log in (original, patched):
        if any(log[key] != digest for key, digest in hashes.items()):
            raise ValueError("runtime log archived PoC/patch hash mismatch")
    if any(original[key] != patched[key] for key in ("test_case_id", "expected")):
        raise ValueError("runtime test case/oracle mismatch")
    if original["target_sha256"] == patched["target_sha256"]:
        raise ValueError("original and patched target hashes must differ")
    triage_ref = _triage(ledger, original["target_sha256"])
    differential = differential_satisfied(original, patched)
    status = "verified" if differential and ledger.run.get("run_mode") == "live" else "needs_validation"
    return hashes, triage_ref, differential, status


def submit(workspace, target_id, run_id, original_log, patched_log):
    """Append raw logs and derived status under RunLedger lock; preserve phase assertions."""
    if not isinstance(target_id, str) or not target_id or normalize_target_id(target_id) != target_id:
        raise ValueError("invalid target-id")
    if not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}", run_id):
        raise ValueError("invalid run-id")
    if not contained(contained(workspace, target_id), "ledger.json").is_file():
        raise ValueError("target ledger is missing")
    with RunLedger(Path(workspace), target_id, run_id) as ledger:
        run, phases = ledger.run, ledger.run["phases"]
        if (run["state"] != "test_complete"
                or [p["phase"] for p in phases] != ["dissect", "analyze", "improve", "test"]
                or any(p["status"] != "ok" for p in phases)
                or any(p.get("artifact_cap") or p.get("incomplete_scan") for p in phases[:2])):
            raise ValueError("runtime submission requires successful test_complete run")
        if not isinstance(run.get("runtime_submissions", []), list):
            raise ValueError("invalid runtime submission history")
        root = contained(ledger.workspace, target_id)
        raw = {"original": _read_regular(original_log, MAX_LOG_BYTES),
               "patched": _read_regular(patched_log, MAX_LOG_BYTES)}
        logs = {variant: _log(content, variant, target_id, run_id)
                for variant, content in raw.items()}
        original, patched = logs["original"], logs["patched"]
        hashes, triage_ref, differential, status = evaluate(ledger, original, patched)
        expected = original["expected"]
        submission_id = uuid.uuid4().hex
        relative = f"reports/submissions/runtime-{submission_id}"
        destination = contained(root, relative)
        destination.mkdir(parents=True, exist_ok=False)
        pointers = {}
        for variant, content in raw.items():
            filename = variant + ".json"
            with (destination / filename).open("xb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            pointers[variant] = {"ref": relative + "/" + filename, "size_bytes": len(content),
                                 "sha256": hashlib.sha256(content).hexdigest()}
        entry = {"submission_id": submission_id, "submitted_utc": utc_now(),
                 "verification_status": status, "differential_satisfied": differential,
                 "evidence_source": "analyst_runtime_logs", "executed_by_cli": False,
                 "test_case_id": original["test_case_id"], "expected": expected,
                 "original_target_sha256": original["target_sha256"],
                 "patched_target_sha256": patched["target_sha256"], **hashes,
                 "triage_ref": triage_ref, "artifacts": pointers}
        run.setdefault("runtime_submissions", []).append(entry)
        run["verification_status"] = status
        ledger.save()
        return entry

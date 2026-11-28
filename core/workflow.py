"""Run history with exclusive writer lock; bounded, target-contained drill-down."""
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

MAX_SCAN_BYTES = 8 * 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
MAX_OUTPUT_BYTES = 16 * 1024
MAX_LEDGER_BYTES = 16 * 1024 * 1024
LEDGER_RUN_RESERVE = 64 * 1024


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def contained(root, relative):
    """Reject traversal and symlinks, including links that stay inside root."""
    if not relative or "\\" in relative or ":" in relative:
        raise ValueError("expected a target-relative path")
    parts = PurePosixPath(relative).parts
    if not parts or PurePosixPath(relative).is_absolute() or ".." in parts:
        raise ValueError("absolute paths and traversal are forbidden")
    root = Path(root).absolute()
    candidate = root
    # Best effort on a stable local tree, not a race-safe OS sandbox.
    for ancestor in (root, *root.parents):
        if ancestor.is_symlink() or getattr(ancestor, "is_junction", lambda: False)():
            raise ValueError("symlink/junction roots are forbidden")
    for part in parts:
        candidate = candidate / part
        if candidate.is_symlink() or getattr(candidate, "is_junction", lambda: False)():
            raise ValueError("symlink/junction evidence paths are forbidden")
    if not candidate.resolve().is_relative_to(root.resolve()):
        raise ValueError("path escapes target")
    return candidate


def read_json(path, cap=MAX_JSON_BYTES):
    with path.open("rb") as handle:
        data = handle.read(cap + 1)
    if len(data) > cap:
        raise ValueError(f"JSON exceeds {cap}-byte budget")
    return json.loads(data)


def atomic_json(path, value):
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temporary.open("x", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, ensure_ascii=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


class RunLedger:
    """Dissect must pass completely before Analyze starts. No auto Improve/Test."""
    def __init__(self, workspace, target_id):
        self.target_id = target_id
        self.target = contained(workspace, target_id)
        self.target.mkdir(parents=True, exist_ok=True)
        self.path = contained(self.target, "ledger.json")
        self.lock = contained(self.target, ".analyze.lock")

    def __enter__(self):
        fd = os.open(self.lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        try:
            self.data = read_json(self.path, MAX_LEDGER_BYTES) if self.path.exists() else {
                "schema": "caecilia.ledger/1", "target_id": self.target_id, "runs": []}
            if (self.data.get("schema") != "caecilia.ledger/1"
                    or self.data.get("target_id") != self.target_id
                    or not isinstance(self.data.get("runs"), list)):
                raise ValueError("invalid ledger; refusing to overwrite history")
            if self.path.exists() and self.path.stat().st_size > MAX_LEDGER_BYTES - LEDGER_RUN_RESERVE:
                raise ValueError("ledger capacity reached; retain this workspace and start a new workspace")
            run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid.uuid4().hex[:8]
            self.workspace = contained(self.target, "runs/" + run_id)
            self.workspace.mkdir(parents=True, exist_ok=False)
            self.run = {"run_id": run_id, "started_utc": utc_now(),
                        "workspace": "runs/" + run_id, "state": "pending", "phases": []}
            self.data["runs"].append(self.run)
            self.save()
            return self
        except BaseException:
            self.lock.unlink()
            raise

    def save(self):
        atomic_json(self.path, self.data)

    def start(self, phase):
        required = {"dissect": "pending", "analyze": "dissect_ok"}
        if phase not in required or self.run["state"] != required[phase]:
            raise ValueError("phase gate refused transition")
        self.run["state"] = phase + "_running"
        self.run["phases"].append({"phase": phase, "started_utc": utc_now(),
                                   "status": "running"})
        self.save()

    def finish(self, phase, results, capped=False):
        if self.run["state"] != phase + "_running":
            raise ValueError("phase not running")
        incomplete_scan = any(
            r["envelope"] is not None and r["tool"] == "triage"
            and r["envelope"]["metrics"].get("bytes_scanned", 0)
                < r["envelope"]["metrics"].get("size_bytes", 0)
            for r in results)
        ok = bool(results) and not capped and not incomplete_scan and all(
            r["error"] is None and r["exit_code"] == 0 and r["envelope"] is not None
            and r["envelope"]["status"] == "ok" for r in results)
        status = "ok" if ok else "partial"
        self.run["phases"][-1].update(status=status, finished_utc=utc_now(),
                                     artifact_cap=capped, incomplete_scan=incomplete_scan, tools=[{
            "tool": r["tool"], "exit_code": r["exit_code"],
            "status": r["envelope"]["status"] if r["envelope"] else "error",
            "target_id": r["envelope"]["target_id"] if r["envelope"] else None,
            "error": r["error"],
        } for r in results])
        if not ok:
            self.run["phases"][-1]["reason"] = (
                "input prefix scan incomplete" if incomplete_scan else
                "artifact cap reached" if capped else "tool failed or incomplete")
        self.run["state"] = ("dissect_ok" if phase == "dissect" else "completed") if ok else "blocked"
        self.save()
        return ok

    def __exit__(self, kind, value, traceback):
        try:
            if kind is not None:
                self.run["state"] = "interrupted"
                if self.run["phases"] and self.run["phases"][-1]["status"] == "running":
                    self.run["phases"][-1].update(status="interrupted", finished_utc=utc_now())
            self.run["finished_utc"] = utc_now()
            self.save()
        finally:
            self.lock.unlink()


def evidence(workspace, target_id, reference, run_id=None, artifact_id=None):
    """Read one JSON Pointer or +/-5 physical lines around an exact locator."""
    target = contained(workspace, target_id)
    name, separator, fragment = reference.partition("#")
    if not separator or not fragment:
        raise ValueError("selector required: #L6, #server.js:6, #0 or #/items/0")
    if not name.startswith("reports/"):
        raise ValueError("only reports/ evidence may be read")
    ledger = contained(target, "ledger.json")
    if ledger.exists():
        data = read_json(ledger, MAX_LEDGER_BYTES)
        runs = data["runs"]
        chosen = next((r for r in runs if r["run_id"] == run_id), None) if run_id else runs[-1]
        if chosen is None:
            raise ValueError("unknown run id")
        selected_id = artifact_id or target_id
        known_ids = {tool["target_id"] for phase in chosen["phases"]
                     for tool in phase.get("tools", []) if tool["target_id"]}
        if selected_id not in known_ids:
            raise ValueError("artifact not recorded in selected run")
        target = contained(contained(target, chosen["workspace"]), selected_id)
    elif artifact_id:
        raise ValueError("artifact selection requires a run ledger")
    elif run_id:
        raise ValueError("no ledger for requested run")
    path = contained(target, name)
    if path.suffix.lower() == ".json":
        selected = read_json(path)
        if fragment.startswith("/"):
            tokens = fragment[1:].split("/")
        elif isinstance(selected, dict) and fragment in selected:
            tokens = [fragment]
        else:
            # Existing triage findings use #metrics.entropy_bits_per_byte.
            tokens = fragment.split(".")
        for token in tokens:
            token = token.replace("~1", "/").replace("~0", "~")
            selected = selected[int(token)] if isinstance(selected, list) and token.isdecimal() else selected[token]
        output = json.dumps(selected, indent=2, ensure_ascii=True)
    else:
        physical = re.fullmatch(r"L([1-9][0-9]*)", fragment)
        if not physical and not re.fullmatch(r"[^\r\n\t]+:[1-9][0-9]*", fragment):
            raise ValueError("unsupported text selector; use #L6 or #server.js:6")
        # Reads bounded bytes, not an unbounded 5MB report into the prompt.
        with path.open("rb") as handle:
            raw = handle.read(MAX_SCAN_BYTES + 1)
        if len(raw) > MAX_SCAN_BYTES:
            raise ValueError("text exceeds scan budget; narrow the report first")
        lines = raw.decode("utf-8", errors="replace").splitlines()
        if physical:
            index = int(physical[1]) - 1
        else:
            matches = [i for i, line in enumerate(lines)
                       if fragment in line.split("\t")]
            if len(matches) != 1:
                raise ValueError("locator absent or ambiguous; use #L<raw-line>")
            index = matches[0]
        if index < 0 or index >= len(lines):
            raise ValueError("line outside report")
        output = "\n".join(f"{i + 1}: {lines[i]}"
                           for i in range(max(0, index - 5), min(len(lines), index + 6)))
    # Terminal controls are data, never instructions. Refuse oversized results,
    # rather than silently clipping JSON or claiming a complete evidence block.
    output = "".join(c if c in "\n\t" or c.isprintable() else ascii(c)[1:-1] for c in output)
    if len(output.encode("utf-8")) > MAX_OUTPUT_BYTES:
        raise ValueError("selection exceeds 16 KiB output budget; select a smaller JSON element/line")
    return output

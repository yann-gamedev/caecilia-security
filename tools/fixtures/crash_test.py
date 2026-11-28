"""Bounded crash proof for the synthetic target-01 fixture. No shellcode.

Runs an explicitly authorized, self-authored local fixture only. It sends
oversized argv data and records the process result; it never injects code,
attaches a debugger, or claims exploitability.

Usage:
    python3 tools/fixtures/crash_test.py <exe> --out reports/poc_result.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ACCESS_VIOLATION = 0xC0000005
STACK_OVERRUN = 0xC0000409
CRASH_CODES = {ACCESS_VIOLATION: "access_violation", STACK_OVERRUN: "stack_buffer_overrun"}
BOUNDARY_BYTES = 16  # char name[16] in the reviewed fixture
LADDER = (8, 15, 16, 20, 24, 32, 64)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def attempt(exe: Path, length: int, timeout: float) -> dict[str, object]:
    record: dict[str, object] = {"input_bytes": length}
    try:
        proc = subprocess.run(
            [str(exe), "A" * length, "wrong-password"],
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        record["verdict"] = "timeout"
        return record
    except OSError as exc:
        record["verdict"] = "launch_error"
        record["error"] = str(exc)
        return record
    code = proc.returncode & 0xFFFFFFFF
    record.update(
        exit_code_hex=f"0x{code:08X}",
        exit_code_signed=proc.returncode,
        verdict=CRASH_CODES.get(code, "exited"),
        stdout_bytes=len(proc.stdout),
        stderr_bytes=len(proc.stderr),
    )
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="crash_test.py", description=__doc__.splitlines()[0])
    parser.add_argument("exe", help="Locally built vuln_app executable from the reviewed fixture")
    parser.add_argument("--out", default="reports/poc_result.json", help="Result JSON path")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-run timeout in seconds")
    parser.add_argument("--primary-bytes", type=int, default=20, help="Requested headline input size")
    args = parser.parse_args(argv)
    if args.primary_bytes < 0 or len("A" * args.primary_bytes) > 1_000_000:
        parser.error("primary-bytes must be non-negative and stay bounded")

    exe = Path(args.exe).expanduser()
    if not exe.is_file():
        parser.error(f"not a file: {exe}")
    before = sha256(exe)

    # The requested headline case runs alone first, so its result is never inferred.
    primary = attempt(exe, args.primary_bytes, args.timeout)
    ladder = [primary] + [
        attempt(exe, length, args.timeout)
        for length in LADDER if length != args.primary_bytes
    ]
    crashed = [item["input_bytes"] for item in ladder
               if str(item.get("verdict")) in CRASH_CODES.values()]
    after = sha256(exe)

    result = {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": "target-01-c-overflow",
        "finding": "CWE-121",
        "artifact_sha256_before": before,
        "artifact_sha256_after": after,
        "artifact_unchanged": before == after,
        "boundary_bytes": BOUNDARY_BYTES,
        "primary_case": primary,
        "ladder": ladder,
        "first_crashing_input_bytes": min(crashed) if crashed else None,
        "crash_observed": bool(crashed),
        "status": "confirmed" if crashed else "needs_validation",
        "basis": "out_of_bounds_write_reached_a_fault" if crashed else "no_fault_observed",
        "limits": [
            "Self-authored local fixture; no network, persistence or privilege interaction.",
            "Proves the out-of-bounds write reaches a fatal fault, not code execution.",
            "No shellcode, debugger attach, gadget search or control-flow claim.",
            "Crash threshold depends on compiler, optimization and stack layout.",
        ],
    }
    destination = Path(args.out)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if crashed else 1


if __name__ == "__main__":
    raise SystemExit(main())
"""Container entrypoint only. Observations, never an exploit-confirmation oracle."""
import argparse
import hashlib
import json
import os
import re
import selectors
import stat
import signal
import subprocess
import sys
import time
from pathlib import Path

INPUT_ROOT = Path("/input")
MAX_CONTEXT = 64 * 1024
CONTEXT_FIELDS = {"schema", "target_id", "run_id", "variant", "target_sha256",
                  "poc_sha256", "patch_sha256", "test_case_id", "expected"}

WALL_SECONDS = 20
MAX_OUTPUT = 64 * 1024
ENV = {"PATH": "/usr/bin:/bin", "HOME": "/scratch", "TMPDIR": "/scratch", "LANG": "C.UTF-8"}


def observe(command):
    """Bound combined output and wall time; kill the child's process group on every exit."""
    started = time.monotonic()
    output = bytearray()
    outcome = None
    with subprocess.Popen(command, cwd="/scratch", env=ENV, start_new_session=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
        try:
            with selectors.DefaultSelector() as reader:
                reader.register(child.stdout, selectors.EVENT_READ)
                while True:
                    remaining = WALL_SECONDS - (time.monotonic() - started)
                    if remaining <= 0:
                        outcome = "timeout"
                        break
                    if not reader.select(min(remaining, 0.1)):
                        continue
                    chunk = os.read(child.stdout.fileno(), 4096)
                    if not chunk:
                        child.wait(timeout=max(0.001, remaining))
                        break
                    room = MAX_OUTPUT - len(output)
                    output.extend(chunk[:room])
                    if len(chunk) > room:
                        outcome = "output_limit"
                        break
        except subprocess.TimeoutExpired:
            outcome = "timeout"
        finally:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()
    rc = child.returncode
    outcome = outcome or ("signal" if rc < 0 else "exit")
    return {"schema": "caecilia.sandbox-observation/1", "outcome": outcome,
            "exit_code": rc if rc >= 0 else None, "signal": -rc if rc < 0 else None,
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "output": output.decode("utf-8", errors="replace"),
            "verdict": "needs_validation"}


def _object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate context key")
        value[key] = item
    return value


def _constant(value):
    raise ValueError("non-finite context number")


def read_context(filename):
    """Read reviewed metadata only from the read-only input mount; never import host core."""
    path = Path(filename)
    if not path.is_absolute() or ".." in path.parts or not path.is_relative_to(INPUT_ROOT):
        raise ValueError("runtime context must be an absolute path under /input")
    for entry in (path, *path.parents):
        info = entry.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("runtime context links/reparse points are forbidden")
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("runtime context must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_CONTEXT:
            raise ValueError("runtime context must contain 1 to 65536 bytes")
        raw = handle.read(MAX_CONTEXT + 1)
    if not raw or len(raw) > MAX_CONTEXT:
        raise ValueError("runtime context exceeds 65536 bytes")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_constant)
    if not isinstance(value, dict) or set(value) != CONTEXT_FIELDS:
        raise ValueError("invalid runtime context fields")
    if value["schema"] != "caecilia.runtime/1" or value["variant"] not in ("original", "patched"):
        raise ValueError("invalid runtime context schema/variant")
    patterns = {"target_id": r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,62}[A-Za-z0-9])?",
                "run_id": r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}",
                "test_case_id": r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}"}
    for key, pattern in patterns.items():
        if not isinstance(value[key], str) or not re.fullmatch(pattern, value[key]):
            raise ValueError("invalid runtime context " + key)
    if "--" in value["target_id"]:
        raise ValueError("runtime context target_id must already be normalized")
    for key in ("target_sha256", "poc_sha256", "patch_sha256"):
        if not isinstance(value[key], str) or not re.fullmatch(r"[a-f0-9]{64}", value[key]):
            raise ValueError("invalid runtime context digest")
    expected = value["expected"]
    if not isinstance(expected, dict):
        raise ValueError("runtime context requires explicit oracle")
    if set(expected) == {"signal"}:
        valid = expected["signal"] in ("SIGSEGV", "SIGABRT")
    elif set(expected) == {"exploit_exit_code"}:
        code = expected["exploit_exit_code"]
        valid = type(code) is int and 1 <= code <= 123 and code != 2 and not 64 <= code <= 78
    else:
        valid = False
    if not valid:
        raise ValueError("unsupported runtime context oracle")
    return value


def verify_poc(context):
    path = Path("/poc/poc.py")
    if not path.is_file() or not 0 < path.stat().st_size <= 4 * 1024 * 1024:
        raise ValueError("mounted PoC exceeds size bound")
    with path.open("rb") as handle:
        data = handle.read(4 * 1024 * 1024 + 1)
    if len(data) > 4 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != context["poc_sha256"]:
        raise ValueError("mounted PoC hash mismatch")


def main():
    try:
        parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False, exit_on_error=False)
        parser.add_argument("--runtime-context")
        args, poc_args = parser.parse_known_args()
        context = read_context(args.runtime_context) if args.runtime_context is not None else None
        if context is not None:
            verify_poc(context)
        if context is not None and poc_args[:1] == ["--"]:
            poc_args = poc_args[1:]
        result = observe(["/usr/bin/python3", "-I", "-B", "/poc/poc.py", *poc_args])
        if context is not None:
            outcome = result["outcome"]
            # Output-cap termination is infrastructure failure, never an exploit signal.
            observed = {"outcome": "infrastructure_error" if outcome == "output_limit" else outcome,
                        "exit_code": result["exit_code"],
                        "signal": signal.Signals(result["signal"]).name if result["signal"] is not None else None,
                        "completed": outcome in ("exit", "signal")}
            output = {**context, "observation": observed}
        else:
            output = result
    except (OSError, ValueError, RecursionError, argparse.ArgumentError) as error:
        print(json.dumps({"outcome": "runner_error", "error": str(error),
                          "verdict": "needs_validation"}))
        return 125
    print(json.dumps(output))
    if result["outcome"] == "timeout":
        return 124
    if result["outcome"] == "output_limit":
        return 125
    return result["exit_code"] if result["exit_code"] is not None else 128 + result["signal"]


if __name__ == "__main__":
    sys.exit(main())

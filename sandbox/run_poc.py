"""Container entrypoint only. Observations, never an exploit-confirmation oracle."""
import json
import os
import selectors
import signal
import subprocess
import sys
import time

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


def main():
    try:
        result = observe(["/usr/bin/python3", "-I", "-B", "/poc/poc.py", *sys.argv[1:]])
    except (OSError, ValueError) as error:
        print(json.dumps({"outcome": "runner_error", "error": str(error),
                          "verdict": "needs_validation"}))
        return 125
    print(json.dumps(result))
    if result["outcome"] == "timeout":
        return 124
    if result["outcome"] == "output_limit":
        return 125
    return result["exit_code"] if result["exit_code"] is not None else 128 + result["signal"]


if __name__ == "__main__":
    sys.exit(main())

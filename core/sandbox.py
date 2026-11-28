"""Prepare a human-reviewed sandbox script for an archived PoC; never invoke a runtime.

python -m core.sandbox TARGET_ID --run RUN_ID --input DIR --image sha256:... [--workspace DIR]
"""
import argparse
import hashlib
import re
import shlex
import stat
import uuid
from pathlib import Path

from core.workflow import RunLedger, contained


SCRIPT = """#!/bin/sh
# GENERATED PLAN ONLY. Review source, PoC, image and controls before running.
# Linux/WSL POSIX shell + local Linux container runtime required.
# On Windows, set INPUT_DIR and POC_FILE to paths visible to that runtime.
set -eu
INPUT_DIR=${{INPUT_DIR:-{input_dir}}}
POC_FILE=${{POC_FILE:-{poc_file}}}
case "$INPUT_DIR" in /*) ;; *) echo 'INPUT_DIR must be an absolute Linux path' >&2; exit 2;; esac
case "$POC_FILE" in /*) ;; *) echo 'POC_FILE must be an absolute Linux path' >&2; exit 2;; esac
# Runtime --mount uses comma separators inside each value, not shell quoting.
case "$INPUT_DIR$POC_FILE" in *,*) echo 'Commas in mount paths are forbidden' >&2; exit 2;; esac
[ -d "$INPUT_DIR" ] && [ -f "$POC_FILE" ] || exit 2
# Inspect only; never pull or build an image from this script.
{engine} image inspect {image} >/dev/null
name={name}
OUT=$(mktemp "${{TMPDIR:-/tmp}}/caecilia-sandbox-out.XXXXXX")
watchdog=
cleanup() {{
    if [ -n "$watchdog" ]; then kill "$watchdog" 2>/dev/null || :; fi
    {engine} rm --force "$name" >/dev/null 2>&1 || :
    rm -f "$OUT"
}}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Create before arming the watchdog: the container exists even if start is slow.
{engine} create --name "$name" --pull=never \\
  --network none --ipc none --read-only{readonly_tmpfs} --user 10001:10001 \\
  --cap-drop ALL --security-opt no-new-privileges=true \\
  --memory 128m --memory-swap 128m --cpus 0.5 --pids-limit 32 \\
  --ulimit cpu=15:15 --ulimit fsize=16777216:16777216 \\
  --ulimit nofile=64:64 --ulimit core=0:0 \\
  --tmpfs /scratch:rw,exec,nosuid,nodev,size=32m,mode=1777 \\
  --workdir /scratch --log-driver none \\
  --mount "type=bind,src=$INPUT_DIR,dst=/input,readonly,{recursive_option}" \\
  --mount "type=bind,src=$POC_FILE,dst=/poc/poc.py,readonly" \\
  --entrypoint /usr/bin/env \\
  {image} -i PATH=/usr/bin:/bin HOME=/scratch TMPDIR=/scratch LANG=C.UTF-8 \\
  /usr/bin/python3 -I -B /opt/caecilia/run_poc.py "$@" >/dev/null
# Hard host-side cap on collected output: 64 x 512-byte blocks (~32 KiB).
# Shares UID 10001 with the PoC, so /proc/1/fd/1 bypasses the in-container cap.
ulimit -f 64
# Outer wall limit also covers a PoC that kills the in-container wrapper.
( sleep 30; {engine} kill "$name" >/dev/null 2>&1 || : ) &
watchdog=$!
set +e
{engine} start --attach "$name" >"$OUT" 2>&1
rc=$?
set -e
bytes=$(wc -c <"$OUT" | tr -d ' ')
dd if="$OUT" bs=16384 count=1 2>/dev/null || :
echo "collected_output_bytes=$bytes (shown up to 16384; hard host cap 32768)" >&2
exit "$rc"
"""

# Docker disables nested bind propagation with bind-recursive=disabled (API 1.45+);
# Podman's parser rejects that key and uses bind-nonrecursive instead.
RECURSIVE_OPTION = {"docker": "bind-recursive=disabled", "podman": "bind-nonrecursive"}
# Podman defaults --read-only-tmpfs=true, which would add writable /tmp, /var/tmp and
# /run next to the bounded scratch mount.
READONLY_TMPFS = {"docker": "", "podman": " --read-only-tmpfs=false"}


def prepare(workspace, target_id, run_id, input_dir, image, engine="docker"):
    """Use the ledger-archived PoC only; preserve ledger and existing submissions."""
    if engine not in {"docker", "podman"}:
        raise ValueError("engine must be docker or podman")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        raise ValueError("image must be a locally reviewed sha256:<64 lowercase hex> image ID")
    root = Path(input_dir).absolute()
    root = contained(root.parent, root.name)
    if not root.is_dir() or root.name not in {"input", "audit-input"}:
        raise ValueError("select the dedicated input/ or run-local audit-input/ directory")
    count, total = 0, 0
    for entry in root.rglob("*"):
        entry = contained(root, entry.relative_to(root).as_posix())
        info = entry.stat()
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)) or info.st_nlink > 1 and entry.is_file():
            raise ValueError("input must contain regular files/directories, no links or special files")
        count += 1
        total += info.st_size if entry.is_file() else 0
        if count > 1000 or total > 64 * 1024 * 1024:
            raise ValueError("input exceeds 1000 entries or 64 MiB; select a smaller fixture")
    with RunLedger(Path(workspace), target_id, run_id) as ledger:
        tests = [p for p in ledger.run["phases"] if p["phase"] == "test" and p["status"] == "ok"]
        if ledger.run["state"] != "test_complete" or len(tests) != 1:
            raise ValueError("sandbox preparation requires an archived test_complete submission")
        artifact = tests[0]["artifacts"]["poc"]
        artifact_root = contained(ledger.workspace, target_id)
        poc = contained(artifact_root, artifact["ref"])
        if not poc.is_file() or not 0 < poc.stat().st_size <= 4 * 1024 * 1024:
            raise ValueError("archived PoC missing or exceeds size limit")
        if hashlib.sha256(poc.read_bytes()).hexdigest() != artifact["sha256"]:
            raise ValueError("archived PoC hash mismatch")
        # Unique plan directory: re-preparing never overwrites prior review material.
        token = uuid.uuid4().hex
        destination = contained(artifact_root, f"reports/submissions/sandbox-{token}")
        destination.mkdir(parents=True, exist_ok=False)
        script = SCRIPT.format(input_dir=shlex.quote(root.as_posix()), poc_file=shlex.quote(poc.as_posix()),
                               image=image, engine=engine, name="caecilia-sandbox-" + token,
                               recursive_option=RECURSIVE_OPTION[engine],
                               readonly_tmpfs=READONLY_TMPFS[engine])
        path = destination / "run_sandbox.sh"
        with path.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(script)
        return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target_id")
    parser.add_argument("--run", required=True)
    parser.add_argument("--workspace", default="rea-workspace")
    parser.add_argument("--input", required=True, type=Path, dest="input_dir")
    parser.add_argument("--image", required=True, help="Local reviewed image ID (sha256:...)")
    parser.add_argument("--engine", choices=("docker", "podman"), default="docker")
    args = parser.parse_args(argv)
    try:
        path = prepare(args.workspace, args.target_id, args.run, args.input_dir, args.image, args.engine)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"sandbox: {error}\n")
    print(f"Prepared only, nothing executed: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

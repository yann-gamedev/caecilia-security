#!/usr/bin/env python3
"""Install an opt-in Git pre-commit gate; never overwrite an existing hook."""
import argparse
import shlex
import subprocess
import sys
from pathlib import Path


def install(root):
    root = Path(subprocess.check_output(["git", "-C", str(root), "rev-parse", "--show-toplevel"],
                                        text=True).strip())
    hook = Path(subprocess.check_output(["git", "-C", str(root), "rev-parse", "--git-path",
                                         "hooks/pre-commit"], text=True).strip())
    if not hook.is_absolute():
        hook = root / hook
    hook.parent.mkdir(parents=True, exist_ok=True)
    content = ("#!/bin/sh\n# caecilia-security: staged Git blobs only; no network or target execution.\n"
               f"exec {shlex.quote(Path(sys.executable).as_posix())} -B tools/ci_gate.py --staged\n")
    with hook.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    hook.chmod(0o755)
    return hook


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", default=".")
    args = parser.parse_args()
    try:
        print(f"Installed: {install(args.root)}")
    except (OSError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Hook not installed: {error}\n")

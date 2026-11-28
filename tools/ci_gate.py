#!/usr/bin/env python3
"""Offline High/Critical gate over Git HEAD or staged blobs, never working-tree secrets."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.static_audit import RULE_DEFS, StaticAuditTool

MAX_FILE = 4 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
POLICY = ".caecilia-ci.json"


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], stderr=subprocess.PIPE, timeout=30)


def entries(root, staged):
    """Git blob identity is the source of truth; never follow filesystem links."""
    if staged:
        changed = set(git(root, "diff", "--cached", "--name-only", "--diff-filter=ACMRT", "-z").split(b"\0"))
        records = git(root, "ls-files", "--stage", "-z").split(b"\0")
    else:
        changed = None
        records = git(root, "ls-tree", "-r", "-z", "HEAD").split(b"\0")
    result = {}
    for record in filter(None, records):
        header, raw_path = record.split(b"\t", 1)
        fields = header.split()
        if staged:
            mode, oid, stage = fields
            if stage != b"0":
                raise ValueError("unmerged index; resolve conflicts first")
        else:
            mode, _, oid = fields
        name = raw_path.decode("utf-8", "strict")
        if changed is not None and raw_path not in changed and name != POLICY:
            continue
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
            raise ValueError("unsupported Git path")
        if mode not in (b"100644", b"100755"):
            raise ValueError("symlinks/submodules are not scanned; review or remove them")
        result[name] = oid.decode("ascii")
    if len(result) > 20000:
        raise ValueError("more than 20000 Git entries")
    return result


def blob(root, oid):
    size = int(git(root, "cat-file", "-s", oid))
    if size > MAX_FILE:
        raise ValueError("Git blob exceeds 4 MiB; scan incomplete")
    return git(root, "cat-file", "blob", oid)


def run(root, staged=False):
    root = Path(git(root, "rev-parse", "--show-toplevel").decode().strip())
    selected = entries(root, staged)
    policy = json.loads(blob(root, selected[POLICY])) if POLICY in selected else {"allowlist": []}
    allowed = {}
    if set(policy) != {"allowlist"} or not isinstance(policy["allowlist"], list):
        raise ValueError("invalid CI policy")
    for item in policy["allowlist"]:
        if (set(item) != {"path", "sha256", "reason"}
                or not all(isinstance(item[k], str) for k in ("path", "sha256", "reason"))
                or not item["reason"].strip()
                or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"]) or item["path"] == POLICY
                or item["path"] in allowed):
            raise ValueError("invalid/duplicate allowlist entry")
        allowed[item["path"]] = item["sha256"]
    total = scanned = exempt = binary = 0
    blocked = False
    with tempfile.TemporaryDirectory(prefix="caecilia-ci-") as scratch:
        scratch = Path(scratch)
        source = scratch / "input"
        source.mkdir()
        for name, oid in sorted(selected.items()):
            data = blob(root, oid)
            total += len(data)
            if total > MAX_TOTAL:
                raise ValueError("snapshot exceeds 64 MiB; scan incomplete")
            if name in allowed:
                if hashlib.sha256(data).hexdigest() != allowed[name]:
                    raise ValueError("allowlisted file changed; review baseline explicitly")
                exempt += 1
                continue
            # One flattened blob per scan: static_audit SKIP_DIRS cannot hide tracked files.
            path = source / ("blob" + Path(name).suffix)
            path.write_bytes(data)
            tool = StaticAuditTool(source, workspace=scratch / "reports", target_id="ci")
            value = tool.run()
            metrics = value.metrics
            high = metrics.get("hits_high", 0)
            critical = metrics.get("hits_critical", 0)
            if high or critical:
                # No matched text or path (which may itself contain a secret) in CI logs.
                print(f"BLOCK blob {oid[:12]}: High={high}, Critical={critical}")
                blocked = True
            if (tool.exit_code(value) or value.status != "ok" or metrics.get("rules_failed")
                    or metrics.get("read_errors") or metrics.get("files_skipped_large")
                    or metrics.get("files_skipped_symlink") or metrics.get("line_scan_truncated")
                    or metrics.get("output_truncated")
                    or any(metrics.get("hits_" + rule.replace("-", "_"), 0) >= metrics["max_hits_per_rule"]
                           for rule, severity, _ in RULE_DEFS if severity in {"high", "critical"})):
                raise ValueError("static audit incomplete; gate fails closed")
            # Source graph caps are advisory; they do not truncate the secret rule scan.
            binary += metrics.get("files_skipped_binary", 0)
            scanned += metrics.get("files_scanned", 0)
            path.unlink()
    print(f"CI gate: scanned={scanned}, binary_skipped={binary}, reviewed_exemptions={exempt}; "
          f"{'BLOCK' if blocked else 'PASS'}")
    return int(blocked)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", default=".")
    parser.add_argument("--staged", action="store_true", help="Scan changed index blobs; default: HEAD tree")
    args = parser.parse_args(argv)
    try:
        return run(args.root, args.staged)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        print("CI gate: ERROR/incomplete; review Git snapshot and CI policy (no secret details logged)", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

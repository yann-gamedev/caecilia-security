#!/usr/bin/env python3
"""caecilia.py - main CLI orchestrator for the caecilia-security phase wrappers.

Runs the standalone phase tools as child processes, reads the JSON envelope each
one prints on stdout, and renders one human-readable "Security Posture Snapshot".

Design notes:
- The wrappers stay the source of truth. This CLI never re-implements analysis,
  never parses raw reports, and never adds findings of its own.
- Stdlib only. The repository keeps a zero-dependency contract, so the snapshot
  renderer is plain fixed-width text instead of an optional rich dependency.
- Non-destructive: the tools run exactly as they would from a shell, with the
  same budgets. Nothing is executed or exploited here; the orchestrator only
  reads envelopes that the tools already emit.

Usage:
    python3 caecilia.py analyze rea-workspace/target-02-web-idor/input
    python3 caecilia.py analyze path/to/app.apk --workspace rea-workspace
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TOOLS_DIR = ROOT / "tools"
DEFAULT_WORKSPACE = "rea-workspace"
DEFAULT_TIMEOUT = 300.0
MAX_ARTIFACTS = 10
MAX_METRICS_SHOWN = 6

ENVELOPE_FIELDS = frozenset(
    {
        "tool", "phase", "target_id", "status", "summary", "metrics",
        "findings", "artifacts", "truncated", "next_suggestions",
    }
)

# Curated snapshot metrics, in display order. Anything absent is skipped; the
# list is a summary view, never a substitute for the full envelope on disk.
METRIC_ORDER = (
    "sha256", "size_bytes", "string_count", "strings_secrets_suspected",
    "entropy_bits_per_byte", "files_scanned", "bytes_scanned", "hits_total",
    "hits_critical", "hits_high", "hits_medium", "source_signal_matches",
    "graph_nodes", "graph_edges", "pe_class", "pe_machine",
)

PHASE_TOOLS = (("triage", "Phase 1"), ("static_audit", "Phase 2"))


# -- invocation -------------------------------------------------------------


def _run_tool(tool: str, target: Path, workspace: Path, target_id: str,
              timeout: float) -> dict[str, object]:
    """Run one wrapper and return {envelope, exit_code, error}."""
    command = [
        sys.executable, "-B", str(TOOLS_DIR / f"{tool}.py"), str(target),
        "--workspace", str(workspace), "--target-id", target_id,
    ]
    outcome: dict[str, object] = {"tool": tool, "exit_code": None, "envelope": None,
                                  "error": None}
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        outcome["error"] = f"timed out after {timeout:g}s"
        return outcome
    except OSError as exc:
        outcome["error"] = f"could not launch: {exc}"
        return outcome

    outcome["exit_code"] = result.returncode
    # The wrapper contract: exactly one envelope object on stdout, diagnostics on
    # stderr. decode from the first brace so any preamble cannot hide it.
    text = result.stdout.strip()
    start = text.find("{")
    if start < 0:
        tail = (result.stderr or "").strip().splitlines()[-1:] or ["no stderr"]
        outcome["error"] = f"no envelope on stdout (exit {result.returncode}): {tail[0]}"
        return outcome
    try:
        envelope, _end = json.JSONDecoder().raw_decode(text[start:])
    except json.JSONDecodeError as exc:
        outcome["error"] = f"envelope is not JSON: {exc}"
        return outcome
    if not isinstance(envelope, dict) or set(envelope) != ENVELOPE_FIELDS:
        outcome["error"] = f"envelope fields do not match the 10-field contract: {sorted(envelope)}"
        return outcome
    outcome["envelope"] = envelope
    return outcome


def _artifacts_for(path: Path) -> tuple[list[Path], bool]:
    """Pick the files triage will fingerprint. Directories are not recursive."""
    if path.is_file():
        return [path], False
    files = sorted(
        (item for item in path.iterdir() if item.is_file() and not item.is_symlink()),
        key=lambda item: item.name,
    )
    return files[:MAX_ARTIFACTS], len(files) > MAX_ARTIFACTS


def _default_target_id(path: Path) -> str:
    """Match the wrappers' input/ convention so reports land in one folder."""
    path = path.resolve()
    if path.is_file():
        return path.parent.parent.name if path.parent.name == "input" else path.stem
    return path.parent.name if path.name == "input" else path.name


def _artifact_ids(target_id: str, artifacts: list[Path]) -> list[str]:
    """Give every artifact its own report folder.

    The stem alone collides when a directory holds ``app.c`` and ``app.exe``:
    both map to ``app`` and the second run silently overwrites the first
    envelope. The full file name is used instead, then made unique.
    Separators are single dashes because the wrappers normalize ids as slugs.
    """
    ids: list[str] = []
    used: set[str] = set()
    for index, item in enumerate(artifacts, start=1):
        candidate = f"{target_id}-{item.name}"
        counter = 2
        while candidate in used:
            candidate = f"{target_id}-{counter}-{item.name}"
            counter += 1
        used.add(candidate)
        ids.append(candidate)
    return ids


# -- rendering --------------------------------------------------------------


def _metric_summary(metrics: dict[str, object]) -> str:
    ordered = [key for key in METRIC_ORDER if key in metrics]
    ordered += [key for key in metrics if key not in METRIC_ORDER]
    shown = ordered[:MAX_METRICS_SHOWN]
    text = "  ".join(f"{key}={metrics[key]}" for key in shown)
    hidden = len(ordered) - len(shown)
    return text + (f"  (+{hidden} more in envelope)" if hidden > 0 else "")


def _finding_line(finding: object) -> str:
    if isinstance(finding, dict):
        values = [finding.get(key) for key in ("id", "kind", "detail", "confidence",
                                               "evidence_ref")]
    elif isinstance(finding, (list, tuple)) and len(finding) == 5:
        values = list(finding)
    else:
        return f"  ?  unrenderable finding shape: {type(finding).__name__}"
    identifier, kind, detail, confidence, reference = values
    return (f"  {identifier}  {kind}  conf={confidence}  {detail}"
            f"  [{reference}]")


def render_snapshot(target: Path, workspace: Path, target_id: str,
                    artifacts: list[Path], artifacts_capped: bool,
                    results: list[dict[str, object]]) -> list[str]:
    width = 78
    lines = [f"Security Posture Snapshot - {target_id}", "=" * width]
    lines.append(f"target      {target}")
    lines.append(f"workspace   {workspace}")
    names = ", ".join(item.name for item in artifacts) or "(no regular files)"
    lines.append(f"triage of   {len(artifacts)} file(s): {names}"
                 + ("  [capped]" if artifacts_capped else ""))
    lines.append("")

    all_ok = True
    findings: list[object] = []
    pointers: list[str] = []
    suggestions: list[str] = []
    for result in results:
        envelope = result["envelope"]
        label = f"{result['tool']}"
        if envelope is None:
            all_ok = False
            lines.append(f"{label:<12} ERROR  {result['error']}")
            continue
        status = str(envelope["status"])
        all_ok = all_ok and status == "ok"
        lines.append(f"{label:<12} {status:<8} exit={result['exit_code']}"
                     f"  phase={envelope['phase']}  target={envelope['target_id']}")
        lines.append(f"  summary: {envelope['summary']}")
        if envelope["metrics"]:
            lines.append(f"  metrics: {_metric_summary(envelope['metrics'])}")
        lines.append(f"  truncated={str(envelope['truncated']).lower()}")
        findings.extend(envelope["findings"])
        pointers.extend(
            f"{envelope['target_id']}/{ref}" for ref in envelope["artifacts"].values()
        )
        suggestions.extend(envelope["next_suggestions"])
        lines.append("")

    lines.append(f"Findings ({len(findings)})")
    if findings:
        lines.extend(_finding_line(item) for item in findings)
        lines.append("  leads only: read reports/ before reporting a finding.")
    else:
        lines.append("  none (no automatic conclusion about safety)")
    lines.append("")

    seen: set[str] = set()
    next_steps = [item for item in suggestions if not (item in seen or seen.add(item))]
    if next_steps:
        lines.append("Next steps")
        lines.extend(f"  - {item}" for item in next_steps[:6])
        lines.append("")

    if pointers:
        lines.append("Report pointers (workspace-relative)")
        lines.extend(f"  {item}" for item in dict.fromkeys(pointers))
        lines.append("")

    verdict = "ok" if all_ok else "partial"
    lines.append(f"Snapshot: {verdict} - {len(results)} tool run(s), "
                 f"{len(findings)} finding(s) - raw evidence stays in the workspace")
    return lines


# -- command ----------------------------------------------------------------


def analyze(path: Path, *, workspace: Path, target_id: str | None,
            timeout: float) -> int:
    if not path.exists():
        print(f"caecilia: not found: {path}", file=sys.stderr)
        return 2
    workspace = workspace.resolve()
    resolved_target = path.resolve()
    target_id = target_id or _default_target_id(resolved_target)

    artifacts, artifacts_capped = _artifacts_for(resolved_target)
    if not artifacts:
        print(f"caecilia: no regular files to fingerprint under {resolved_target}",
              file=sys.stderr)
        return 2

    # One artifact keeps the shared target id; several get their own id so their
    # reports do not overwrite each other.
    triage_ids = [target_id] if len(artifacts) == 1 else _artifact_ids(target_id, artifacts)
    results: list[dict[str, object]] = []
    for artifact, artifact_id in zip(artifacts, triage_ids):
        results.append(_run_tool("triage", artifact, workspace, artifact_id, timeout))
    results.append(_run_tool("static_audit", resolved_target, workspace, target_id,
                             timeout))

    for line in render_snapshot(resolved_target, workspace, target_id, artifacts,
                                artifacts_capped, results):
        print(line)
    return 0 if all(result["envelope"] is not None
                    and result["envelope"]["status"] == "ok" for result in results) else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="caecilia.py",
        description=(
            "Orchestrate the caecilia-security phase wrappers and render one "
            "Security Posture Snapshot. Read-only: no execution, exploitation or "
            "network access is triggered by this CLI."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Run Phase 1 (triage) and Phase 2 (static audit) on a target",
    )
    analyze_parser.add_argument("target", help="File or directory to analyze")
    analyze_parser.add_argument(
        "--workspace", default=DEFAULT_WORKSPACE,
        help=f"Workspace root (default: {DEFAULT_WORKSPACE})",
    )
    analyze_parser.add_argument(
        "--target-id",
        help="Override the engagement id; defaults to the input/ parent or the file stem",
    )
    analyze_parser.add_argument(
        "--timeout", type=float, default=DEFAULT_TIMEOUT,
        help=f"Per-tool timeout in seconds (default: {DEFAULT_TIMEOUT:g})",
    )
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    return analyze(Path(args.target), workspace=Path(args.workspace),
                   target_id=args.target_id, timeout=args.timeout)


if __name__ == "__main__":
    sys.exit(main())
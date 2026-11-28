#!/usr/bin/env python3
"""caecilia.py - main CLI orchestrator for the caecilia-security phase wrappers.

Runs the standalone phase tools as child processes, reads the JSON envelope each
one prints on stdout, and renders one human-readable "Security Posture Snapshot".

Design notes:
- The wrappers stay the source of truth. Analyze reads envelopes only; explicit
  get-evidence reads a bounded report selection. No findings are added.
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
import math
import shutil
import subprocess
import sys
from pathlib import Path

from tools.base import Artifacts, Envelope, EnvelopeError, Finding, normalize_target_id
from core.workflow import RunLedger, contained, evidence
from core.report import generate as generate_report
from core.runtime import submit as submit_runtime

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
    try:
        envelope = json.loads(result.stdout)
        if not isinstance(envelope, dict) or set(envelope) != ENVELOPE_FIELDS:
            raise ValueError("envelope fields do not match the 10-field contract")
        validated = Envelope(**{
            **envelope, "artifacts": Artifacts(**envelope["artifacts"]),
            "findings": [Finding(**item) for item in envelope["findings"]],
        })
        if validated.tool != tool or validated.target_id != target_id:
            raise ValueError("envelope identity mismatch")
    except (ValueError, TypeError, KeyError, EnvelopeError) as exc:
        outcome["error"] = f"invalid envelope: {exc}"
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
    # Index first: normalization/truncation and case-insensitive filesystems
    # cannot collapse distinct artifact ids even for hostile or very long names.
    return [normalize_target_id(f"a{index}-{target_id[:20]}-{item.name}")
            for index, item in enumerate(artifacts, start=1)]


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

    all_ok = not artifacts_capped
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
        metrics = envelope["metrics"]
        prefix_incomplete = (result["tool"] == "triage"
                             and metrics.get("bytes_scanned", 0) < metrics.get("size_bytes", 0))
        all_ok = all_ok and status == "ok" and result["exit_code"] == 0 and not prefix_incomplete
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
            timeout: float, run_mode: str = "live") -> int:
    if not path.exists():
        raise ValueError(f"not found: {path}")
    if path.is_symlink() or not (path.is_file() or path.is_dir()):
        raise ValueError("target must be a regular file or directory, not a symlink")
    resolved_target = path.resolve()
    # An engagement folder means its input/, not its ledger, runs and reports.
    if resolved_target.is_dir() and (resolved_target / "input").is_dir():
        resolved_target = contained(resolved_target, "input")
    target_id = target_id or _default_target_id(resolved_target)
    if not target_id or normalize_target_id(target_id) != target_id:
        raise ValueError("target-id must be a normalized slug of at most 64 characters")
    artifacts, artifacts_capped = _artifacts_for(resolved_target)
    if not artifacts:
        raise ValueError(f"no regular files to fingerprint under {resolved_target}")
    if resolved_target.is_dir() and contained(workspace, target_id).resolve().is_relative_to(resolved_target):
        raise ValueError("output workspace lies inside scan target; select input/ or another workspace")
    triage_ids = [target_id] if len(artifacts) == 1 else _artifact_ids(target_id, artifacts)
    results = []
    with RunLedger(workspace, target_id, run_mode=run_mode) as ledger:
        run_workspace = ledger.workspace
        print(f"Run: {ledger.run['run_id']}")
        print(f"Ledger: {ledger.path}")
        ledger.start("dissect")
        for artifact, artifact_id in zip(artifacts, triage_ids):
            result = _run_tool("triage", artifact, run_workspace, artifact_id, timeout)
            result["artifact_name"] = artifact.name
            results.append(result)
        if ledger.finish("dissect", results, capped=artifacts_capped):
            ledger.start("analyze")
            audit_target = resolved_target
            if resolved_target.is_file():
                # Audit only the requested file, never unrelated sibling files.
                audit_target = contained(run_workspace, "audit-input")
                audit_target.mkdir()
                shutil.copyfile(resolved_target, audit_target / resolved_target.name)
            audit = _run_tool("static_audit", audit_target, run_workspace, target_id, timeout)
            results.append(audit)
            ledger.finish("analyze", [audit])
        else:
            ledger.run["phases"].append({"phase": "analyze", "status": "blocked",
                                         "reason": "Dissect gate incomplete"})
            print("Analyze: blocked (Dissect gate incomplete)")
        for line in render_snapshot(resolved_target, run_workspace, target_id, artifacts,
                                    artifacts_capped, results):
            print(line)
        print(f"State: {ledger.run['state']}")
        return 0 if ledger.run["state"] == "completed" else 1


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
    analyze_parser.add_argument("--run-mode", choices=("mock", "live"), default="live",
                                help="Provenance label; live does not imply LLM use or verification")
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
    evidence_parser = subparsers.add_parser("get-evidence", help="Read a bounded report selection")
    evidence_parser.add_argument("target_id")
    evidence_parser.add_argument("evidence_ref", help="reports/file#L6, #server.js:6, #0 or #/items/0")
    evidence_parser.add_argument("--workspace", default=DEFAULT_WORKSPACE)
    evidence_parser.add_argument("--run", help="Run id; defaults to latest, legacy reports if no ledger")
    evidence_parser.add_argument("--artifact", help="Recorded artifact target id for multi-artifact triage")
    runtime_parser = subparsers.add_parser("submit-runtime", help="Ingest paired analyst runtime logs; no execution")
    runtime_parser.add_argument("target_id")
    runtime_parser.add_argument("--run", required=True)
    runtime_parser.add_argument("--workspace", default=DEFAULT_WORKSPACE)
    runtime_parser.add_argument("--original-log", required=True, type=Path)
    runtime_parser.add_argument("--patched-log", required=True, type=Path)
    report_parser = subparsers.add_parser("generate-report", help="Write a consolidated Markdown report; no execution")
    report_parser.add_argument("target_id")
    report_parser.add_argument("--run", required=True)
    report_parser.add_argument("--workspace", default=DEFAULT_WORKSPACE)
    for command in ("submit-improve", "submit-test"):
        submit_parser = subparsers.add_parser(command, help="Archive agent-authored phase results; no execution")
        submit_parser.add_argument("target_id")
        submit_parser.add_argument("--run", required=True)
        submit_parser.add_argument("--workspace", default=DEFAULT_WORKSPACE)
        if command == "submit-improve":
            submit_parser.add_argument("--report", required=True)
            submit_parser.add_argument("--patch", required=True)
        else:
            submit_parser.add_argument("--poc", required=True)
            submit_parser.add_argument("--verdict", choices=("confirmed", "disproved", "mock_confirmed", "mock_disproved"), required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "submit-runtime":
            print(json.dumps(submit_runtime(Path(args.workspace), args.target_id, args.run,
                                            args.original_log, args.patched_log), indent=2))
            return 0
        if args.command == "generate-report":
            print(generate_report(Path(args.workspace), args.target_id, args.run))
            return 0
        if args.command.startswith("submit-"):
            if not args.target_id or normalize_target_id(args.target_id) != args.target_id:
                raise ValueError("invalid target-id")
            phase = args.command.removeprefix("submit-")
            files = {"report": args.report, "patch": args.patch} if phase == "improve" else {"poc": args.poc}
            with RunLedger(Path(args.workspace), args.target_id, args.run) as ledger:
                entry = ledger.submit(phase, files, getattr(args, "verdict", None))
                print(json.dumps({"run_id": args.run, "state": ledger.run["state"],
                                  "submission": entry}, indent=2))
            return 0
        if args.command == "get-evidence":
            if not args.target_id or normalize_target_id(args.target_id) != args.target_id:
                raise ValueError("invalid target-id")
            print(evidence(Path(args.workspace), args.target_id, args.evidence_ref,
                           args.run, args.artifact))
            return 0
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            parser.error("--timeout must be finite and positive")
        return analyze(Path(args.target), workspace=Path(args.workspace),
                       target_id=args.target_id, timeout=args.timeout, run_mode=args.run_mode)
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        print(f"caecilia: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
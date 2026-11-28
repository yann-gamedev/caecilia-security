"""Consolidate one recorded run into inert, local Markdown; never execute or call an LLM."""
import hashlib
import html
import json
import re
from pathlib import Path

from core.workflow import RunLedger, contained, read_json, utc_now
from core.runtime import _log, evaluate
from tools.base import Artifacts, Envelope, Finding, normalize_target_id


FIELDS = {"tool", "phase", "target_id", "status", "summary", "metrics", "findings",
          "artifacts", "truncated", "next_suggestions"}


def cell(value):
    """Single-line Markdown text, without active links, HTML, headings or table breaks."""
    text = html.escape(" ".join(str(value).split()), quote=False)
    return re.sub(r"([\\`*_{}\[\]()#+.!|>-])", r"\\\1", text)


def literal(text, language="text"):
    # A longer fence prevents target/AI text escaping into active Markdown or HTML.
    fence = "`" * max(3, max((len(m[0]) + 1 for m in re.finditer(r"`+", text)), default=0))
    return f"{fence}{language}\n{text}\n{fence}"


def envelope(run_dir, tool, phase):
    artifact_id = tool["target_id"]
    path = contained(run_dir, f"{artifact_id}/reports/{tool['tool']}.json")
    value = read_json(path)
    if not isinstance(value, dict) or set(value) != FIELDS:
        raise ValueError("invalid 10-field envelope")
    checked = Envelope(**{**value, "artifacts": Artifacts(**value["artifacts"]),
                          "findings": [Finding(**f) for f in value["findings"]]})
    if (checked.tool != tool["tool"] or checked.target_id != artifact_id
            or checked.phase != phase or checked.status != "ok"):
        raise ValueError("envelope identity/phase/status mismatch")
    return value, path.relative_to(run_dir).as_posix()


def submission(run_dir, target_id, artifact):
    path = contained(contained(run_dir, target_id), artifact["ref"])
    if not path.is_file() or not 0 < path.stat().st_size <= 4 * 1024 * 1024:
        raise ValueError("submission missing or exceeds 4 MiB")
    with path.open("rb") as handle:
        data = handle.read(4 * 1024 * 1024 + 1)
    if (len(data) != artifact["size_bytes"] or len(data) > 4 * 1024 * 1024
            or hashlib.sha256(data).hexdigest() != artifact["sha256"]):
        raise ValueError("submission size/hash mismatch")
    return data.decode("utf-8", errors="replace")


def generate(workspace, target_id, run_id):
    if not target_id or normalize_target_id(target_id) != target_id:
        raise ValueError("invalid target-id")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}", run_id):
        raise ValueError("invalid run-id")
    target = contained(Path(workspace), target_id)
    # Reject missing ledgers without creating a target/lock as a side effect.
    if not contained(target, "ledger.json").is_file():
        raise ValueError("target ledger is missing")
    with RunLedger(Path(workspace), target_id, run_id) as ledger:
        run = ledger.run
        expected = {"completed": ["dissect", "analyze"],
                    "improve_complete": ["dissect", "analyze", "improve"],
                    "test_complete": ["dissect", "analyze", "improve", "test"]}
        phases = run["phases"]
        if (run["state"] not in expected or [p["phase"] for p in phases] != expected[run["state"]]
                or any(p["status"] != "ok" for p in phases)
                or any(p.get("artifact_cap") or p.get("incomplete_scan") for p in phases[:2])):
            raise ValueError("report requires at least completed Dissect and Analyze")
        sources, triage, audits = [], [], []
        for phase in phases[:2]:
            tools = phase.get("tools", [])
            if not tools or len(tools) > 10:
                raise ValueError("missing or excessive recorded tools")
            for tool in tools:
                if (tool["tool"] != {"dissect": "triage", "analyze": "static_audit"}[phase["phase"]]
                        or tool["exit_code"] != 0 or tool.get("error") or tool["status"] != "ok"):
                    raise ValueError("recorded tool did not succeed")
                value, pointer = envelope(ledger.workspace, tool, phase["phase"])
                sources.append(pointer)
                (triage if phase["phase"] == "dissect" else audits).append((tool, value))
        analysis = None
        for phase in phases[2:]:
            required = {"report", "patch"} if phase["phase"] == "improve" else {"poc"}
            if set(phase["artifacts"]) != required:
                raise ValueError("missing or unexpected submission artifacts")
            for role, artifact in phase["artifacts"].items():
                text = submission(ledger.workspace, target_id, artifact)
                sources.append(f"{target_id}/{artifact['ref']} (SHA-256 {artifact['sha256']})")
                if phase["phase"] == "improve" and role == "report":
                    analysis = text
        if len(phases) >= 3 and analysis is None:
            raise ValueError("Improve analysis report is missing")
        test = phases[3] if len(phases) == 4 else None
        runtime = run.get("runtime_submissions", [])
        status = "needs_validation"
        if runtime:
            latest = runtime[-1]
            if set(latest["artifacts"]) != {"original", "patched"} or test is None:
                raise ValueError("invalid runtime artifact roles")
            logs = {}
            for variant, artifact in latest["artifacts"].items():
                text = submission(ledger.workspace, target_id, artifact)
                logs[variant] = _log(text.encode("utf-8"), variant, target_id, run_id)
                sources.append(f"{target_id}/{artifact['ref']} (SHA-256 {artifact['sha256']})")
            _, _, _, status = evaluate(ledger, logs["original"], logs["patched"])
        metrics_count = sum(len(v["metrics"]) for _, v in audits)
        hits = sum(v["metrics"].get("hits_total", 0) for _, v in audits)
        lines = [f"# Executive Security Report — {cell(target_id)}", "",
                 f"Generated (UTC): {utc_now()}", f"Run: {cell(run_id)}",
                 f"Run state: {cell(run['state'])}", f"Run mode: {cell(run.get('run_mode', 'legacy_unknown'))}", "",
                 "## Executive Summary", "",
                 f"- Artifacts inventoried: {len(triage)}.",
                 f"- Phase 2 metric entries: {metrics_count}; scanner candidate hits: {cell(hits)}.",
                 f"- Verification: **{status}** (analyst differential logs required; not attested execution).",
                 "- Scanner candidates and AI claims are not independently verified vulnerabilities.", "",
                 "## 1. Target Identity", "",
                 "Directory/engagement identity is the target ID; hashes below identify individual files, not the directory.", "",
                 "| Artifact ID | Recorded file name | SHA-256 | Size (bytes) |",
                 "|---|---|---|---|"]
        for tool, value in triage:
            m = value["metrics"]
            lines.append("| " + " | ".join(cell(v) for v in (
                value["target_id"], tool.get("artifact_name", "Not recorded (legacy run)"),
                m.get("sha256", "Not recorded"), m.get("size_bytes", "Not recorded"))) + " |")
        lines += ["", "## 2. Security Posture Summary", "",
                  "All Phase 1/2 envelope fields follow. Metric counts are not vulnerability counts."]
        for _, value in triage + audits:
            lines += ["", f"### {cell(value['tool'])} — {cell(value['target_id'])}", "",
                      f"Status: {cell(value['status'])}; truncated: {cell(value['truncated'])}", "",
                      cell(value["summary"]), "", "| Metric | Value |", "|---|---|"]
            lines += [f"| {cell(k)} | {cell(v)} |" for k, v in value["metrics"].items()]
            lines += ["", "#### Scanner Candidates", "",
                      literal(json.dumps(value["findings"], indent=2, ensure_ascii=False), "json"),
                      "", "#### Coverage and Next Steps", ""]
            lines += [f"- {cell(v)}" for v in value["next_suggestions"]] or ["- None recorded."]
            lines += ["", "Envelope artifact pointers (not expanded):",
                      literal(json.dumps(value["artifacts"], indent=2))]
        lines += ["", "## 3. AI Findings & Analysis", "",
                  "**Untrusted AI-authored analysis**, not independently verified. Literal Markdown is shown "
                  "to prevent embedded HTML, external images or links from activating.", "",
                  literal(analysis, "markdown") if analysis is not None else "Not submitted (Improve phase absent).",
                  "", "## 4. PoC / Verification Status", "",
                  f"- Effective verification status: **{status}**.",
                  "- Runtime evidence source: analyst-submitted logs, not cryptographic attestation."]
        if test:
            lines += [f"- Submitted verdict: {cell(test.get('verdict', 'Not recorded'))}.",
                      f"- Verdict source: {cell(test.get('verdict_source', 'unknown'))}.",
                      f"- Executed by CLI (recorded): {cell(test.get('executed_by_cli', 'unknown'))}.",
                      "- A submitted confirmed/disproved/mock verdict "
                      "is not proof of execution, exploitability, or patch efficacy."]
        else:
            lines += ["- Test phase not submitted; no PoC verdict available."]
        lines += ["", "## 5. Provenance & Limitations", "",
                  f"- Source ledger: {cell(target_id)}/ledger.json, selected run only.",
                  "- Raw reports, source code, patch content, PoC code and API configuration are not loaded into this report.",
                  "- Envelope hashes are not recorded by the current ledger; only submitted artifacts have verified SHA-256.",
                  "- AI analysis may contain secrets or inaccurate claims: review/redact before sharing.",
                  "- This renderer neither calls APIs nor executes code, changes verdicts, or rewrites history.", "",
                  "### Source References", ""]
        lines += [f"- {cell(s)}" for s in sources]
        data = ("\n".join(lines) + "\n").encode("utf-8")
        if len(data) > 8 * 1024 * 1024:
            raise ValueError("report exceeds 8 MiB budget")
        path = contained(target, f"final_report_{run_id}.md")
        # Exclusive creation: existing review artifacts must never be overwritten.
        with path.open("xb") as handle:
            try:
                handle.write(data)
                handle.flush()
            except BaseException:
                handle.close()  # Windows cannot unlink an open file.
                path.unlink(missing_ok=True)
                raise
        return path

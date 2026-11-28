#!/usr/bin/env python3
"""static_audit.py — Phase 2 (Analyze) secret and configuration sweep.

Purpose
-------
Sweep an already-extracted tree for secret-shaped and configuration-shaped
strings, and return one normalized envelope. These are **leads, not findings**:
the agent must open each hit, read the surrounding context, and confirm whether
the value is live, bundled, and reachable before it may report anything.

What it does
------------
* walks a directory with a fixed, reviewed rule set
* skips binary files, symlinks, VCS data, dependencies, and its own reports
* caps hits per rule so a minified bundle cannot flood the context
* redacts token-shaped substrings before anything is written
* writes bounded redacted candidates to ``reports/static_audit.raw``
* records lexical source/sink/control candidates in ``reports/security_graph.json``
* writes conditional source-fix invariants and test guidance in a remediation aux file

What it does not do
-------------------
* no network access, no execution of scanned content
* no severity judgement: the severity shown is the rule's default
* no confirmation: every hit stays ``confirmed=false`` in spirit

Exit codes
----------
0  complete             1  partial (a rule or a file failed)
2  invalid invocation   3  refused (root, home, or not a directory)
5  unexpected failure

Usage
-----
    python3 tools/static_audit.py rea-workspace/eng-001/extracted
    python3 tools/static_audit.py ./extracted --max-hits 100 --max-file-bytes 2000000
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

try:  # imported as a package (tools.static_audit)
    from .base import (
        DEFAULT_WORKSPACE,
        BaseSecurityTool,
        Envelope,
        Finding,
        Phase,
        Status,
        one_line,
    )
except ImportError:  # executed as a script (python3 tools/static_audit.py)
    from base import (  # type: ignore[no-redef]
        DEFAULT_WORKSPACE,
        BaseSecurityTool,
        Envelope,
        Finding,
        Phase,
        Status,
        one_line,
    )

# Rule set: id, default severity, extended regex (matched case-insensitively).
RULE_DEFS: tuple[tuple[str, str, str], ...] = (
    ("aws-access-key", "critical", r"AKIA[0-9A-Z]{16}"),
    ("github-token", "high", r"gh[pousr]_[A-Za-z0-9]{36,}"),
    ("private-key-block", "critical", r"-----BEGIN ([A-Z]+ )?PRIVATE KEY-----"),
    (
        "jwt",
        "high",
        r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    ),
    (
        "db-connection-string",
        "critical",
        r"(postgres|postgresql|mysql|mongodb|mongodb\+srv|redis|amqp)://[^\s\"']+:[^\s\"']+@",
    ),
    (
        "generic-api-key",
        "medium",
        r"(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*[\"'][^\"']{8,}[\"']",
    ),
    (
        "password-assignment",
        "medium",
        r"(password|passwd|pwd)\s*[:=]\s*[\"'][^\"']{4,}[\"']",
    ),
    (
        "internal-url",
        "info",
        r"https?://(localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})",
    ),
)

SEVERITIES = ("critical", "high", "medium", "info")

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "evidence",
    "reports",
    "poc",
    "__pycache__",
    ".venv",
    "venv",
}

# Generic redaction: long token-like runs become a short prefix plus their length.
TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]{16,}")

# Key/value redaction runs first. A short password such as "hunter2" is still a
# credential, and a length threshold must never decide whether it is masked.
KEY_VALUE_REDACTIONS = (
    # scheme://user:password@host -> keep scheme, user, and host
    (
        re.compile(
            r"(?i)((?:postgres|postgresql|mysql|mongodb|mongodb\+srv|redis|amqp)"
            r"://[^\s\"'/:]+:)([^\s\"'@]+)(@)"
        ),
        r"\1<redacted>\3",
    ),
    # password = "..." -> keep the key, mask the value
    (
        re.compile(r"(?i)((?:password|passwd|pwd)\s*[:=]\s*[\"'])([^\"']+)([\"'])"),
        r"\1<redacted>\3",
    ),
    # api_key = "..." -> keep the key, mask the value
    (
        re.compile(
            r"(?i)((?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*[\"'])"
            r"([^\"']{4,})([\"'])"
        ),
        r"\1<redacted>\3",
    ),
)

SECRET_PATTERNS = (
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
    re.compile(r"-----BEGIN ([A-Z]+ )?PRIVATE KEY-----"),
)
MAX_LINE_SCAN = 200_000
MAX_GRAPH_NODES = 256
MAX_GRAPH_EDGES = 512
MAX_AUX_BYTES = 256 * 1024
MAX_RAW_BYTES = 2 * 1024 * 1024
MAX_RETAINED_HITS = 2000

# Lexical signals, not dataflow. Matches may occur in comments, strings or dead code.
SOURCE_RULE_DEFS = (
    ("request-input", "trust_source_candidate", r"\b(?:request|req)\s*\.\s*(?:args|form|json|body|query|params|headers|cookies)\b"),
    ("process-input", "trust_source_candidate", r"\b(?:process\.(?:argv|env)|sys\.argv|os\.environ|input\s*\()"),
    ("command-call", "sink_candidate", r"\b(?:subprocess\.(?:run|call|Popen|check_output)|os\.system|(?:child_process\.)?exec(?:Sync)?)\s*\("),
    ("sql-call", "sink_candidate", r"\b(?:execute|executemany|query|rawQuery)\s*\("),
    ("html-write", "sink_candidate", r"\b(?:innerHTML|outerHTML|dangerouslySetInnerHTML|document\.write)\b"),
    ("network-call", "sink_candidate", r"\b(?:fetch|requests\.(?:get|post|request)|urlopen)\s*\("),
    ("file-access", "sink_candidate", r"\b(?:open|readFile|writeFile|sendFile)\s*\("),
    ("validation-call", "control_candidate", r"\b(?:validate|safeParse|parseInt|is_valid|fullmatch)\s*\("),
    ("authorization-call", "control_candidate", r"\b(?:authorize|check_permission|has_permission|requireAuth)\s*\("),
    ("encoding-call", "control_candidate", r"\b(?:escape|escapeHtml|sanitize|encodeURIComponent)\s*\("),
)
SOURCE_RULES = tuple((name, role, re.compile(pattern)) for name, role, pattern in SOURCE_RULE_DEFS)
SOURCE_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".php", ".rb", ".go", ".java", ".cs"}

# Invariant, smallest conditional source fix, negative case, preserved behavior.
REMEDIATION_GUIDANCE = {
    "request-input": ("Untrusted request data cannot choose privileged behavior unchecked.", "Validate at the receiving boundary; authorize the resource at the final trusted decision.", "Reject absent, wrong-type, oversized and other-tenant inputs.", "A valid authorized request still succeeds."),
    "process-input": ("Environment and command-line values are untrusted configuration.", "Parse and allowlist values before privileged use; fail closed on missing values.", "Reject malformed and out-of-range configuration without falling back to unsafe defaults.", "Approved configuration preserves expected behavior."),
    "command-call": ("Untrusted data never becomes shell syntax or chooses an unrestricted executable.", "Use an argument vector without a shell and allowlist executable and options at this call.", "Metacharacters and option-like inputs cannot execute a second command.", "Approved command with literal arguments retains expected output."),
    "sql-call": ("Untrusted values cannot change query structure or resource ownership.", "Bind values at this query; allowlist dynamic identifiers and enforce tenant scope.", "Quotes and other-tenant identifiers cannot broaden query results.", "Authorized query returns the same intended records."),
    "html-write": ("Untrusted content cannot become executable markup.", "Use text output or context-specific encoding at this write; sanitize only intended rich HTML.", "Event handlers and script-like markup render inert.", "Allowed text and required safe formatting still render."),
    "network-call": ("Outbound requests cannot escape the approved destination policy.", "Check scheme, resolved destination and every redirect at the request boundary.", "Reject loopback, private destinations and redirects escaping policy in an offline mock.", "Approved destination and required redirects still work."),
    "file-access": ("Caller-controlled paths cannot escape the authorized storage root.", "Enforce resolved-path containment and no-follow opening at this access; check resource ownership.", "Reject traversal, absolute paths and symlink escapes in disposable fixtures.", "Authorized in-root file access still works."),
    "validation-call": ("Validation must cover the exact value later consumed and fail closed.", "Check validation result before use and pass only the validated representation onward.", "Malformed, missing and alternate-representation values cannot bypass rejection.", "Boundary-valid values remain accepted."),
    "authorization-call": ("Every privileged resource operation checks the current principal and resource.", "Enforce authorization at the final trusted operation, not only a caller or UI.", "Anonymous, revoked-role and other-tenant requests fail without state change.", "Authorized same-tenant operation still succeeds."),
    "encoding-call": ("Encoding or sanitization matches the final output context.", "Apply context-specific encoding at output; do not reuse URL encoding as HTML safety.", "Context-breaking characters remain inert at the actual rendering boundary.", "Ordinary text retains intended display."),
}
for _rule_id, _, _ in RULE_DEFS:
    if _rule_id == "internal-url":
        REMEDIATION_GUIDANCE[_rule_id] = (
            "Internal addresses are not exposed across an unintended trust boundary.",
            "Remove an unintended bundled endpoint at its configuration source, only after confirming exposure.",
            "Public build fixture excludes the confirmed internal endpoint.",
            "Intended local-development configuration still works.",
        )
    else:
        REMEDIATION_GUIDANCE[_rule_id] = (
            "No live credential or private key is embedded in distributed source or configuration.",
            "If confirmed live, revoke or rotate it and replace this literal with approved secret injection.",
            "Build fixture with a dummy credential is rejected by the secret check; absent secret fails closed.",
            "Approved runtime secret injection still authenticates against an offline stub.",
        )

COVERAGE_GAPS = [
    "Lexical subset only, selected source suffixes and first match per rule/line; comments, strings and dead code can match; aliases and other languages can be missed.",
    "No AST, call graph, taint propagation, reachability, cross-file or deployment analysis.",
    "Control candidates do not prove validation, authorization or sanitizer effectiveness; absence is not a flaw.",
    "Binary, oversized, symlink and excluded directories are skipped; long lines and all output are bounded.",
    "No scanned code executed, no network validation, no confirmed vulnerabilities or automatic patches.",
    "Redacted or shortened path labels include a digest; resolve them within the owner source tree, not as literal paths.",
    "Symlink checks are best effort, not a race-safe filesystem sandbox; scan a stable extraction snapshot.",
]


def safe_location(value: str, limit: int = 160) -> str:
    """Bound and redact untrusted path labels; digest keeps shortened locators distinct."""
    label = redact(value.replace("\n", "").replace("\r", "")).encode("ascii", "backslashreplace").decode("ascii")
    # Escape ASCII controls before bounding; JSON expands even DEL to six bytes.
    label = "".join(char if 32 <= ord(char) < 127 else f"\\x{ord(char):02x}" for char in label)
    if label != value or len(label) > limit:
        label = label[:limit - 17] + "~" + hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:16]
    return label


def bounded_json(document: dict) -> str:
    """Fixed schemas and caps must remain below the auxiliary output ceiling."""
    output = json.dumps(document, indent=2, ensure_ascii=True) + "\n"
    if len(output.encode("utf-8")) > MAX_AUX_BYTES:
        raise ValueError("static audit auxiliary output exceeded fixed byte budget")
    return output


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    pattern: re.Pattern[str]


def compile_rules() -> tuple[list[Rule], list[str]]:
    rules: list[Rule] = []
    failed: list[str] = []
    for rule_id, severity, pattern in RULE_DEFS:
        try:
            rules.append(Rule(rule_id, severity, re.compile(pattern, re.IGNORECASE)))
        except re.error as exc:
            failed.append(f"{rule_id}: {exc}")
    return rules, failed


def redact(text: str) -> str:
    """Remove secret-shaped values before they reach a report or the model."""
    for pattern, replacement in KEY_VALUE_REDACTIONS:
        text = pattern.sub(replacement, text)

    for pattern in SECRET_PATTERNS:
        text = pattern.sub(lambda match: f"{match.group(0)[:4]}...", text)

    def repl(match: re.Match) -> str:
        value = match.group(0)
        if len(value) >= 16:
            return f"{value[:4]}...({len(value)})"
        return value

    return TOKEN_RE.sub(repl, text)


def derive_target_id(path: Path) -> str:
    """Prefer the engagement folder under rea-workspace as the target id."""
    parts = path.resolve().parts
    if "rea-workspace" in parts:
        index = parts.index("rea-workspace")
        if index + 1 < len(parts):
            return parts[index + 1]
    return path.name or "static-audit"


def looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


class StaticAuditTool(BaseSecurityTool):
    """Phase 2: produce redacted, capped, unconfirmed secret leads."""

    tool = "static_audit"
    phase = Phase.ANALYZE
    raw_name = "static_audit.raw"

    def __init__(
        self,
        target: str | Path,
        *,
        workspace: str | Path = DEFAULT_WORKSPACE,
        target_id: str | None = None,
        max_hits: int = 200,
        max_file_bytes: int = 4 * 1024 * 1024,
        max_files: int = 20_000,
        max_graph_nodes: int = MAX_GRAPH_NODES,
        max_graph_edges: int = MAX_GRAPH_EDGES,
    ) -> None:
        path = Path(target).expanduser()
        if not path.is_absolute():
            path = (Path.cwd() / path).resolve()
        self.target_dir_path = path
        self.max_hits = max(1, int(max_hits))
        self.max_file_bytes = max(1, int(max_file_bytes))
        self.max_files = max(1, int(max_files))
        self.max_graph_nodes = min(MAX_GRAPH_NODES, max(1, int(max_graph_nodes)))
        self.max_graph_edges = min(MAX_GRAPH_EDGES, max(0, int(max_graph_edges)))
        super().__init__(target_id or derive_target_id(path), workspace=workspace)
        self._exit_code = 0

    def exit_code(self, envelope: Envelope) -> int:
        return self._exit_code

    def _refuse(self, summary: str, code: int, suggestion: str) -> Envelope:
        self._exit_code = code
        return self.finalize(
            status=Status.ERROR,
            summary=summary,
            next_suggestions=[suggestion],
        )

    def _validate_target(self) -> Envelope | None:
        path = self.target_dir_path
        if not path.exists():
            return self._refuse(
                f"target does not exist: {path}",
                3,
                "pass an extracted directory inside rea-workspace/",
            )
        if not path.is_dir():
            return self._refuse(
                f"not a directory: {path}",
                3,
                "pass a directory tree, not a single file",
            )
        resolved = path.resolve()
        if resolved == Path(resolved.anchor) or resolved == Path.home().resolve():
            return self._refuse(
                f"refusing to scan {resolved}; point at an engagement extraction directory",
                3,
                "scan rea-workspace/<target-id>/ instead of a root or home directory",
            )
        return None

    def run(self) -> Envelope:
        self._exit_code = 0

        refusal = self._validate_target()
        if refusal is not None:
            return refusal

        rules, failed_rules = compile_rules()
        counts: dict[str, int] = {rule.id: 0 for rule in rules}
        hits_by_severity: dict[str, int] = {severity: 0 for severity in SEVERITIES}

        findings: list[Finding] = []
        raw_lines: list[str] = []

        files_scanned = 0
        files_skipped_binary = 0
        files_skipped_large = 0
        files_skipped_symlink = 0
        read_errors = 0
        bytes_scanned = 0
        cap_reached = False
        file_cap_reached = False
        line_cap_reached = False
        output_cap_reached = False
        raw_bytes = 0
        nodes: list[dict] = []
        edges: list[dict] = []
        graph_dropped_nodes = 0
        graph_dropped_edges = 0
        source_counts = {name: 0 for name, _, _ in SOURCE_RULES}
        observed_rules: set[str] = set()

        for root, dirs, filenames in os.walk(self.target_dir_path, followlinks=False):
            dirs[:] = sorted(
                name
                for name in dirs
                if name not in SKIP_DIRS and not name.startswith(".git")
            )
            for filename in sorted(filenames):
                if files_scanned >= self.max_files:
                    file_cap_reached = True
                    break

                path = Path(root) / filename
                if path.is_symlink():
                    files_skipped_symlink += 1
                    continue
                try:
                    size = path.stat().st_size
                except OSError:
                    read_errors += 1
                    continue
                if size > self.max_file_bytes:
                    files_skipped_large += 1
                    continue

                try:
                    # Bound the read even if the file grows after stat.
                    with path.open("rb") as handle:
                        data = handle.read(self.max_file_bytes + 1)
                    if len(data) > self.max_file_bytes:
                        files_skipped_large += 1
                        continue
                except OSError:
                    read_errors += 1
                    continue

                if looks_binary(data):
                    files_skipped_binary += 1
                    continue

                files_scanned += 1
                bytes_scanned += len(data)
                text = data.decode("utf-8", errors="replace")

                try:
                    relative = path.relative_to(self.target_dir_path).as_posix()
                except ValueError:
                    relative = path.name
                relative = safe_location(relative)
                file_nodes: list[dict] = []
                source_file = path.suffix.lower() in SOURCE_SUFFIXES

                for line_no, line in enumerate(text.splitlines(), 1):
                    line_truncated = len(line) > MAX_LINE_SCAN
                    if line_truncated:
                        line_cap_reached = True
                        line = line[:MAX_LINE_SCAN]
                    if source_file:
                        for source_rule, role, pattern in SOURCE_RULES:
                            match = pattern.search(line)
                            if match is None:
                                continue
                            observed_rules.add(source_rule)
                            source_counts[source_rule] += 1
                            if len(nodes) >= self.max_graph_nodes:
                                graph_dropped_nodes += 1
                                continue
                            node = {
                                "id": f"N-{len(nodes) + 1:04d}",
                                "rule": source_rule,
                                "role": role,
                                "locator": {"path": relative, "line": line_no, "column": match.start() + 1},
                                "evidence": "lexical_match_only",
                                "confirmed": False,
                            }
                            nodes.append(node)
                            file_nodes.append(node)
                    for rule in rules:
                        if counts[rule.id] >= self.max_hits:
                            cap_reached = True
                            continue
                        if not rule.pattern.search(line):
                            continue

                        counts[rule.id] += 1
                        hits_by_severity[rule.severity] += 1

                        observed_rules.add(rule.id)
                        # A cut can remove a credential terminator; omit previews rather than redact incomplete syntax.
                        preview = "<omitted: line exceeds scan limit>" if line_truncated else one_line(redact(line.strip()), 220)
                        raw_line = f"{rule.id}\t{rule.severity}\t{relative}:{line_no}\t{preview}"
                        raw_size = len((raw_line + "\n").encode("utf-8"))
                        if len(raw_lines) >= MAX_RETAINED_HITS or raw_bytes + raw_size > MAX_RAW_BYTES - 4096:
                            output_cap_reached = True
                            continue
                        raw_bytes += raw_size
                        raw_lines.append(raw_line)
                        findings.append(
                            Finding(
                                id=f"S-{len(findings) + 1:03d}",
                                kind=(
                                    "secret_candidate"
                                    if rule.severity in ("critical", "high")
                                    else "pattern_hit"
                                ),
                                detail=one_line(
                                    f"rule={rule.id} severity={rule.severity} "
                                    f"{relative}:{line_no} preview={preview}",
                                    760,
                                ),
                                confidence=(
                                    0.35
                                    if rule.severity in ("critical", "high")
                                    else 0.2
                                ),
                                evidence_ref=(
                                    f"{self.raw_ref}#{relative}:{line_no}"
                                ),
                            )
                        )

                # Unordered pairs in encounter order: same file, never inferred flow.
                for index, left in enumerate(file_nodes):
                    for right in file_nodes[index + 1:]:
                        if left["role"] == right["role"]:
                            continue
                        if len(edges) >= self.max_graph_edges:
                            graph_dropped_edges += 1
                            continue
                        edges.append({
                            "source": left["id"], "target": right["id"],
                            "relationship": "file_level_co_occurrence",
                            "proven_taint": False, "proven_reachability": False,
                        })

            if file_cap_reached:
                break

        graph_truncated = bool(graph_dropped_nodes or graph_dropped_edges)
        scan_truncated = cap_reached or file_cap_reached or line_cap_reached or output_cap_reached
        graph_ref = self.write_aux("security_graph.json", bounded_json({
            "schema": "caecilia.security-graph/1",
            "phase": Phase.ANALYZE,
            "semantics": "Observed lexical nodes only; edges are file-level co-occurrence, not proven taint or reachability.",
            "nodes": nodes, "edges": edges,
            "limits": {"nodes": self.max_graph_nodes, "edges": self.max_graph_edges, "bytes": MAX_AUX_BYTES},
            "truncated": graph_truncated or scan_truncated,
            "dropped_nodes": graph_dropped_nodes, "dropped_edges": graph_dropped_edges,
            "signal_matches": sum(source_counts.values()),
            "coverage_gaps": COVERAGE_GAPS,
            "scan_limits": {"files": self.max_files, "file_bytes": self.max_file_bytes, "line_chars": MAX_LINE_SCAN},
            "scan_truncation": {"rule_hits": cap_reached, "files": file_cap_reached, "lines": line_cap_reached, "output": output_cap_reached},
            "skipped": {"binary": files_skipped_binary, "large": files_skipped_large, "symlink": files_skipped_symlink, "read_errors": read_errors},
        }))
        remediation_ref = self.write_aux("static_audit_remediation.json", bounded_json({
            "schema": "caecilia.remediation-guidance/1",
            "phase": Phase.IMPROVE,
            "purpose": "Remediation hardening guidance only; confirm source context before choosing a fix. No patches applied or tests executed.",
            "graph_ref": graph_ref,
            "truncated": graph_truncated or scan_truncated,
            "rules": [
                {"rule": rule_id, "observed": rule_id in observed_rules,
                 "invariant": guidance[0], "smallest_source_fix": guidance[1],
                 "negative_test": guidance[2], "regression_test": guidance[3],
                 "locator_ref": graph_ref if rule_id in source_counts else self.raw_ref,
                 "requires_manual_validation": True}
                for rule_id, guidance in sorted(REMEDIATION_GUIDANCE.items())
            ],
            "coverage_gaps": COVERAGE_GAPS,
        }))

        total_hits = sum(counts.values())
        rules_hit = sum(1 for count in counts.values() if count)
        size_label = (
            f"{bytes_scanned / (1024 * 1024):.1f} MB"
            if bytes_scanned >= 1024 * 1024
            else f"{bytes_scanned / 1024:.1f} KB"
        )
        severity_bits = ", ".join(
            f"{hits_by_severity[severity]} {severity}"
            for severity in SEVERITIES
            if hits_by_severity[severity]
        )

        if total_hits:
            summary = (
                f"Scanned {files_scanned} files ({size_label}) with {len(rules)} rules: "
                f"{total_hits} candidate hits across {rules_hit} rules "
                f"({severity_bits}). Candidates only; read each context before reporting."
            )
        else:
            summary = (
                f"Scanned {files_scanned} files ({size_label}) with {len(rules)} rules: "
                "no candidate hits. This is not proof the tree is clean."
            )

        summary += (
            f" Source signals: {sum(source_counts.values())}; lexical candidates only, "
            "not dataflow or confirmed flaws. See reports/security_graph.json and "
            "reports/static_audit_remediation.json; skipped content and capped output leave coverage gaps."
        )
        header = [
            "# caecilia-security static_audit: redacted candidate hits",
            f"# target: {safe_location(str(self.target_dir_path))}",
            f"# graph: {graph_ref}; remediation: {remediation_ref}",
            f"# truncated: {scan_truncated or graph_truncated or len(findings) > self.max_findings}",
            "# source signals are lexical only; graph edges are file-level co-occurrence, not proven flow",
            "# coverage gaps: " + " ".join(COVERAGE_GAPS),
            f"# files_scanned: {files_scanned}",
            f"# rules: {len(rules)} (failed: {len(failed_rules)})",
            f"# hits: {total_hits}",
            "# rule\tseverity\tlocation\tpreview",
        ]
        self.write_raw("\n".join(header + raw_lines) + "\n")

        metrics: dict[str, object] = {
            "files_scanned": files_scanned,
            "files_skipped_binary": files_skipped_binary,
            "files_skipped_large": files_skipped_large,
            "files_skipped_symlink": files_skipped_symlink,
            "read_errors": read_errors,
            "bytes_scanned": bytes_scanned,
            "rules_total": len(rules),
            "rules_failed": len(failed_rules),
            "hits_total": total_hits,
            "hits_critical": hits_by_severity["critical"],
            "hits_high": hits_by_severity["high"],
            "hits_medium": hits_by_severity["medium"],
            "hits_info": hits_by_severity["info"],
            "max_hits_per_rule": self.max_hits,
            "max_file_bytes": self.max_file_bytes,
            "source_signal_matches": sum(source_counts.values()),
            "graph_nodes": len(nodes),
            "graph_edges": len(edges),
            "graph_dropped_nodes": graph_dropped_nodes,
            "graph_dropped_edges": graph_dropped_edges,
            "line_scan_truncated": line_cap_reached,
            "output_truncated": output_cap_reached,
            "scan_ms": self.elapsed_ms(),
        }
        for rule_id, count in counts.items():
            metrics[f"hits_{rule_id.replace('-', '_')}"] = count

        status = Status.PARTIAL if failed_rules or read_errors else Status.OK
        if status != Status.OK:
            self._exit_code = 1

        truncated = scan_truncated or graph_truncated or len(findings) > self.max_findings

        suggestions: list[str] = [
            f"read {graph_ref}; inspect source context, never infer taint from co-occurrence",
            f"read {remediation_ref} for conditional smallest fixes and negative/regression test guidance",
        ]
        if total_hits:
            suggestions.append(
                "read the file:line for each candidate and confirm the value is live and reachable"
            )
            suggestions.append(
                "rotate any confirmed credential before writing the finding, then check git history"
            )
        if cap_reached:
            suggestions.append(
                f"per-rule cap of {self.max_hits} reached; narrow the tree or raise --max-hits"
            )
        if file_cap_reached:
            suggestions.append(
                f"file cap of {self.max_files} reached; scan a narrower subtree"
            )
        if failed_rules:
            suggestions.append(f"repair failed rules: {'; '.join(failed_rules)[:180]}")
        if read_errors:
            suggestions.append(f"{read_errors} files could not be read; check permissions")
        if not suggestions:
            suggestions.append("expand the rule set or scan a deeper extraction path")

        return self.finalize(
            status=status,
            summary=summary,
            metrics=metrics,
            findings=findings,
            truncated=truncated,
            next_suggestions=suggestions[:4],
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="static_audit.py",
        description=(
            "Phase 2 secret sweep. Emits the normalized caecilia-security "
            "envelope; bounded redacted candidates, lexical graph and remediation guidance go to reports/."
        ),
    )
    parser.add_argument("target", help="Extracted directory to scan")
    parser.add_argument(
        "--workspace",
        default=str(DEFAULT_WORKSPACE),
        help="Workspace root (default: rea-workspace)",
    )
    parser.add_argument(
        "--target-id",
        help="Override the target id; defaults to the engagement folder",
    )
    parser.add_argument(
        "--max-hits",
        type=int,
        default=200,
        help="Maximum hits retained per rule (default: 200)",
    )
    parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=4 * 1024 * 1024,
        help="Skip files larger than this (default: 4 MiB)",
    )
    parser.add_argument(
        "--max-files",
        type=int,
        default=20_000,
        help="Stop after this many files (default: 20000)",
    )
    args = parser.parse_args(argv)

    tool = StaticAuditTool(
        args.target,
        workspace=args.workspace,
        target_id=args.target_id,
        max_hits=args.max_hits,
        max_file_bytes=args.max_file_bytes,
        max_files=args.max_files,
    )
    return tool.execute()


if __name__ == "__main__":
    sys.exit(main())

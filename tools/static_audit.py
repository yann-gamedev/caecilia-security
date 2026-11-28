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
* writes the full candidate list to ``reports/static_audit.raw``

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
    ) -> None:
        path = Path(target).expanduser()
        if not path.is_absolute():
            path = (Path.cwd() / path).resolve()
        self.target_dir_path = path
        self.max_hits = max(1, int(max_hits))
        self.max_file_bytes = max(1, int(max_file_bytes))
        self.max_files = max(1, int(max_files))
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
        rule_by_id = {rule.id: rule for rule in rules}
        counts: dict[str, int] = {rule.id: 0 for rule in rules}
        hits_by_severity: dict[str, int] = {severity: 0 for severity in SEVERITIES}

        findings: list[Finding] = []
        raw_lines: list[str] = []
        seen: set[tuple[str, str, int]] = set()

        files_scanned = 0
        files_skipped_binary = 0
        files_skipped_large = 0
        files_skipped_symlink = 0
        read_errors = 0
        bytes_scanned = 0
        cap_reached = False
        file_cap_reached = False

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
                    data = path.read_bytes()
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
                relative = relative.replace("\n", "").replace("\r", "")

                for line_no, line in enumerate(text.splitlines(), 1):
                    if len(line) > MAX_LINE_SCAN:
                        line = line[:MAX_LINE_SCAN]
                    for rule in rules:
                        if counts[rule.id] >= self.max_hits:
                            cap_reached = True
                            continue
                        if not rule.pattern.search(line):
                            continue

                        key = (rule.id, relative, line_no)
                        if key in seen:
                            continue
                        seen.add(key)
                        counts[rule.id] += 1
                        hits_by_severity[rule.severity] += 1

                        preview = one_line(redact(line.strip()), 220)
                        raw_lines.append(
                            f"{rule.id}\t{rule.severity}\t{relative}:{line_no}\t{preview}"
                        )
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

            if file_cap_reached:
                break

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

        header = [
            "# caecilia-security static_audit: redacted candidate hits",
            f"# target: {self.target_dir_path}",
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
            "scan_ms": self.elapsed_ms(),
        }
        for rule_id, count in counts.items():
            metrics[f"hits_{rule_id.replace('-', '_')}"] = count

        status = Status.PARTIAL if failed_rules or read_errors else Status.OK
        if status != Status.OK:
            self._exit_code = 1

        truncated = cap_reached or file_cap_reached or len(findings) > self.max_findings

        suggestions: list[str] = []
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
            "envelope; the full redacted candidate list goes to reports/."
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

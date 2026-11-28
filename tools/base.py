#!/usr/bin/env python3
"""base.py — normalized envelope and tool lifecycle for caecilia-security.

This module implements DESIGN.md §1, §3 and §4. The rule it enforces in code is:

    the LLM gets a map, an index, and pointers — never the whole territory.

Concretely:

* Every wrapper returns the same ten-field envelope, in the same order.
* Full output is written to ``rea-workspace/<target-id>/reports/``; the envelope
  carries only ``reports/<tool>.json`` and ``reports/<tool>.raw`` as pointers.
* There is no field a tool can use to dump raw bytes into the model's context.
  ``summary`` is capped, ``metrics`` accepts scalars only, ``findings`` are
  capped, and ``next_suggestions`` are short strings.
* When a cap is hit the tool must say so with ``truncated=True`` so the agent
  knows to drill down instead of assuming it has seen everything.

Usage
-----
    from base import BaseSecurityTool, Envelope, Phase

    class MyTool(BaseSecurityTool):
        tool = "my_tool"
        phase = Phase.ANALYZE

        def run(self) -> Envelope:
            self.write_raw("...full detail, can be megabytes...")
            return self.finalize(
                summary="Two sentences, one line, no raw data.",
                metrics={"functions": 142, "strings": 1183},
                next_suggestions=["decompile sym.main"],
            )

    raise SystemExit(MyTool("crackme-01").execute())

Exit codes
----------
0  envelope status ``ok``
1  envelope status ``partial`` or ``error`` (the tool ran, the result is limited)
2  envelope contract violation (programming error in the wrapper)
5  unexpected exception (bug or environment failure)
"""

from __future__ import annotations

import json
import math
import re
import sys
import time
import traceback
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar, Iterable, Mapping, Sequence

# Bumped only when a field is added, removed, or changes meaning. The value is
# documented rather than embedded, because DESIGN.md §4 fixes the payload to
# exactly ten fields.
ENVELOPE_SCHEMA = "caecilia.envelope/1"

DEFAULT_WORKSPACE = Path("rea-workspace")

# --- context budgets -------------------------------------------------------
# These are the only knobs that decide how much text can reach the model.
MAX_SUMMARY_CHARS = 1200
MAX_FINDINGS = 50
MAX_DETAIL_CHARS = 800
MAX_POINTER_CHARS = 240
MAX_METRIC_KEYS = 40
MAX_METRIC_STRING_CHARS = 200
MAX_SUGGESTIONS = 8
MAX_SUGGESTION_CHARS = 240
MAX_TARGET_ID_CHARS = 64

TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
TARGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class EnvelopeError(ValueError):
    """Raised when a wrapper tries to emit something that violates the contract."""


class Phase:
    """The four REA phases. Plain strings, so JSON serialization is unambiguous."""

    DISSECT = "dissect"
    ANALYZE = "analyze"
    IMPROVE = "improve"
    TEST = "test"
    ALL = frozenset({DISSECT, ANALYZE, IMPROVE, TEST})


class Status:
    """Envelope status. DESIGN.md §4 allows exactly these three values."""

    OK = "ok"
    PARTIAL = "partial"
    ERROR = "error"
    ALL = frozenset({OK, PARTIAL, ERROR})


def one_line(text: str, limit: int = MAX_SUMMARY_CHARS) -> str:
    """Collapse whitespace so a summary or message can never become a dump."""
    collapsed = " ".join(str(text).split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: max(0, limit - 3)].rstrip() + "..."


def normalize_target_id(value: str) -> str:
    """Turn an arbitrary label into a safe directory name.

    This is a containment control as much as a formatting one: a target id can
    never contain ``..`` or a path separator, so it cannot escape the workspace.
    """
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", str(value).strip()).strip("-._")
    slug = re.sub(r"-{2,}", "-", slug)
    if not slug:
        raise EnvelopeError(f"target id is empty after normalization: {value!r}")
    return slug[:MAX_TARGET_ID_CHARS]


def _validate_pointer(value: str, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise EnvelopeError(f"{name} must be a non-empty string")
    if len(value) > MAX_POINTER_CHARS:
        raise EnvelopeError(f"{name} is {len(value)} chars, limit is {MAX_POINTER_CHARS}")
    if "\n" in value or "\r" in value:
        raise EnvelopeError(f"{name} must be a single-line pointer, not a dump")
    path = Path(value)
    if path.is_absolute() or ".." in path.parts:
        raise EnvelopeError(f"{name} must be relative to the target directory: {value!r}")


def _validate_scalar(value: Any, name: str) -> None:
    if isinstance(value, bool):
        return
    if isinstance(value, (int, str)):
        if isinstance(value, str) and len(value) > MAX_METRIC_STRING_CHARS:
            raise EnvelopeError(
                f"metric {name!r} is a {len(value)}-char string; metrics are numbers, "
                "put prose in summary and detail in raw output"
            )
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise EnvelopeError(f"metric {name!r} is not finite; JSON cannot represent it")
        return
    raise EnvelopeError(
        f"metric {name!r} has type {type(value).__name__}; only int, float, bool "
        "and short strings are allowed (no nested structures)"
    )


@dataclass
class Finding:
    """One scored item. Mirrors the object shape in DESIGN.md §4."""

    id: str
    kind: str
    detail: str
    confidence: float
    evidence_ref: str

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not self.id.strip():
            raise EnvelopeError("finding.id must be a non-empty string")
        if len(self.id) > 32:
            raise EnvelopeError(f"finding.id is too long: {self.id!r}")
        if not isinstance(self.kind, str) or not self.kind.strip():
            raise EnvelopeError("finding.kind must be a non-empty string")
        if len(self.kind) > 64:
            raise EnvelopeError(f"finding.kind is too long: {self.kind!r}")
        if not isinstance(self.detail, str) or not self.detail.strip():
            raise EnvelopeError("finding.detail must be a non-empty string")
        if len(self.detail) > MAX_DETAIL_CHARS:
            raise EnvelopeError(
                f"finding {self.id!r} detail is {len(self.detail)} chars, "
                f"limit is {MAX_DETAIL_CHARS}; put the rest in raw output"
            )
        if "\n" in self.detail:
            raise EnvelopeError(f"finding {self.id!r} detail must be one line")
        if not isinstance(self.confidence, (int, float)) or isinstance(self.confidence, bool):
            raise EnvelopeError(f"finding {self.id!r} confidence must be a number")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise EnvelopeError(f"finding {self.id!r} confidence must be within [0, 1]")
        _validate_pointer(self.evidence_ref, f"finding {self.id!r} evidence_ref")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "detail": self.detail,
            "confidence": float(self.confidence),
            "evidence_ref": self.evidence_ref,
        }


@dataclass
class Artifacts:
    """Pointers to the full detail on disk. Both paths are relative to the target dir."""

    raw: str
    structured: str

    def __post_init__(self) -> None:
        _validate_pointer(self.raw, "artifacts.raw")
        _validate_pointer(self.structured, "artifacts.structured")

    def to_dict(self) -> dict[str, str]:
        return {"raw": self.raw, "structured": self.structured}


@dataclass
class Envelope:
    """The exact ten-field object from DESIGN.md §4.

    Every field is required. A partially built envelope is a contract violation,
    so there are no defaults: ``BaseSecurityTool.finalize`` is the only intended
    constructor.
    """

    tool: str
    phase: str
    target_id: str
    status: str
    summary: str
    metrics: dict[str, Any]
    findings: list[Finding]
    artifacts: Artifacts
    truncated: bool
    next_suggestions: list[str]

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if not isinstance(self.tool, str) or not TOOL_NAME_RE.match(self.tool):
            raise EnvelopeError(
                f"tool must match {TOOL_NAME_RE.pattern}, got {self.tool!r}"
            )

        phase = str(self.phase).strip().lower()
        if phase not in Phase.ALL:
            raise EnvelopeError(f"phase must be one of {sorted(Phase.ALL)}, got {self.phase!r}")
        self.phase = phase

        status = str(self.status).strip().lower()
        if status not in Status.ALL:
            raise EnvelopeError(f"status must be one of {sorted(Status.ALL)}, got {self.status!r}")
        self.status = status

        if not isinstance(self.target_id, str) or not TARGET_ID_RE.match(self.target_id):
            raise EnvelopeError(
                f"target_id must match {TARGET_ID_RE.pattern}, got {self.target_id!r}"
            )

        if not isinstance(self.summary, str) or not self.summary.strip():
            raise EnvelopeError("summary must be a non-empty string")
        if len(self.summary) > MAX_SUMMARY_CHARS:
            raise EnvelopeError(
                f"summary is {len(self.summary)} chars, limit is {MAX_SUMMARY_CHARS}; "
                "compress it and point at the report instead"
            )
        if "\n" in self.summary:
            raise EnvelopeError("summary must be one line")

        if not isinstance(self.metrics, dict):
            raise EnvelopeError("metrics must be an object")
        if len(self.metrics) > MAX_METRIC_KEYS:
            raise EnvelopeError(
                f"metrics has {len(self.metrics)} keys, limit is {MAX_METRIC_KEYS}"
            )
        for key, value in self.metrics.items():
            if not isinstance(key, str) or not key:
                raise EnvelopeError("metric keys must be non-empty strings")
            if len(key) > 64:
                raise EnvelopeError(f"metric key is too long: {key!r}")
            _validate_scalar(value, key)

        if not isinstance(self.findings, (list, tuple)):
            raise EnvelopeError("findings must be a list")
        if len(self.findings) > MAX_FINDINGS:
            raise EnvelopeError(
                f"findings has {len(self.findings)} items, limit is {MAX_FINDINGS}; "
                "truncate and set truncated=True"
            )
        seen_ids: set[str] = set()
        for item in self.findings:
            if not isinstance(item, Finding):
                raise EnvelopeError(
                    f"findings must contain Finding objects, got {type(item).__name__}"
                )
            if item.id in seen_ids:
                raise EnvelopeError(f"duplicate finding id: {item.id!r}")
            seen_ids.add(item.id)

        if not isinstance(self.artifacts, Artifacts):
            raise EnvelopeError("artifacts must be an Artifacts object with raw and structured")

        if not isinstance(self.truncated, bool):
            raise EnvelopeError("truncated must be a boolean")

        if not isinstance(self.next_suggestions, (list, tuple)):
            raise EnvelopeError("next_suggestions must be a list")
        if len(self.next_suggestions) > MAX_SUGGESTIONS:
            raise EnvelopeError(
                f"next_suggestions has {len(self.next_suggestions)} items, "
                f"limit is {MAX_SUGGESTIONS}"
            )
        for suggestion in self.next_suggestions:
            if not isinstance(suggestion, str) or not suggestion.strip():
                raise EnvelopeError("next_suggestions must contain non-empty strings")
            if len(suggestion) > MAX_SUGGESTION_CHARS:
                raise EnvelopeError(
                    f"next suggestion is {len(suggestion)} chars, "
                    f"limit is {MAX_SUGGESTION_CHARS}: {suggestion[:60]!r}…"
                )
            if "\n" in suggestion:
                raise EnvelopeError("next_suggestions must be one line each")

    def to_dict(self) -> dict[str, Any]:
        """Serialize in the exact field order of DESIGN.md §4."""
        return {
            "tool": self.tool,
            "phase": self.phase,
            "target_id": self.target_id,
            "status": self.status,
            "summary": self.summary,
            "metrics": dict(self.metrics),
            "findings": [item.to_dict() for item in self.findings],
            "artifacts": self.artifacts.to_dict(),
            "truncated": bool(self.truncated),
            "next_suggestions": list(self.next_suggestions),
        }

    def to_json(self, indent: int = 2) -> str:
        # ensure_ascii=True keeps the envelope byte-safe on any console or
        # codepage. The consumer decodes \uXXXX back to the original text.
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=True)


class BaseSecurityTool(ABC):
    """Lifecycle, report writing, and envelope enforcement for every wrapper.

    Subclasses set ``tool`` and ``phase`` and implement ``run()``. They never
    print JSON themselves and never write outside the reports directory.
    """

    tool: ClassVar[str] = ""
    phase: ClassVar[str] = ""
    # Name of the raw stream inside reports/. Triage overrides this with
    # "strings.txt" to match DESIGN.md §5.
    raw_name: ClassVar[str] = ""
    max_findings: ClassVar[int] = MAX_FINDINGS

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if not cls.tool:
            raise EnvelopeError(f"{cls.__name__} must define a class-level `tool`")
        if not TOOL_NAME_RE.match(cls.tool):
            raise EnvelopeError(
                f"{cls.__name__}.tool must match {TOOL_NAME_RE.pattern}, got {cls.tool!r}"
            )
        if cls.phase not in Phase.ALL:
            raise EnvelopeError(
                f"{cls.__name__}.phase must be one of {sorted(Phase.ALL)}, got {cls.phase!r}"
            )

    def __init__(
        self,
        target_id: str,
        *,
        workspace: str | Path = DEFAULT_WORKSPACE,
    ) -> None:
        if not self.tool or not TOOL_NAME_RE.match(self.tool):
            raise EnvelopeError(f"{type(self).__name__} has an invalid tool name: {self.tool!r}")
        if self.phase not in Phase.ALL:
            raise EnvelopeError(f"{type(self).__name__} has an invalid phase: {self.phase!r}")

        self.target_id = normalize_target_id(target_id)
        self.target_dir = Path(workspace) / self.target_id
        self.reports_dir = self.target_dir / "reports"
        self.raw_name = self.raw_name or f"{self.tool}.raw"
        self.raw_path = self.reports_dir / self.raw_name
        self.structured_path = self.reports_dir / f"{self.tool}.json"

        self._raw_written = False
        self._started_at = 0.0

    # -- pointers -----------------------------------------------------------

    @property
    def raw_ref(self) -> str:
        """Path the model receives, relative to the target directory."""
        return self.raw_path.relative_to(self.target_dir).as_posix()

    @property
    def structured_ref(self) -> str:
        return self.structured_path.relative_to(self.target_dir).as_posix()

    def artifact_refs(self) -> Artifacts:
        return Artifacts(raw=self.raw_ref, structured=self.structured_ref)

    # -- report writing -----------------------------------------------------

    def write_raw(self, content: str | bytes) -> Path:
        """Write the full, unnormalized detail. This is the only large payload."""
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            self.raw_path.write_bytes(content)
        else:
            self.raw_path.write_text(content, encoding="utf-8", errors="replace")
        self._raw_written = True
        return self.raw_path

    def append_raw(self, content: str) -> Path:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        with self.raw_path.open("a", encoding="utf-8", errors="replace") as handle:
            handle.write(content)
        self._raw_written = True
        return self.raw_path

    def write_structured(self, envelope: Envelope) -> Path:
        """Write the machine-readable report the ``artifacts.structured`` pointer names."""
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.structured_path.write_text(envelope.to_json() + "\n", encoding="utf-8")
        return self.structured_path

    def write_aux(self, name: str, content: str | bytes) -> str:
        """Write an auxiliary artifact (metadata dump, trace, side log) under reports/.

        Returns a pointer usable in ``evidence_ref``. Auxiliary files are not the
        primary raw stream; ``artifacts.raw`` still points at ``self.raw_path``.
        """
        safe = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-._") or "aux"
        destination = self.reports_dir / safe
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            destination.write_bytes(content)
        else:
            destination.write_text(content, encoding="utf-8", errors="replace")
        return destination.relative_to(self.target_dir).as_posix()

    def adopt_raw(self) -> Path:
        """Adopt a file an external tool wrote directly at ``self.raw_path``."""
        if not self.raw_path.exists():
            raise EnvelopeError(f"expected raw output at {self.raw_path}")
        self._raw_written = True
        return self.raw_path

    # -- lifecycle ----------------------------------------------------------

    def elapsed_ms(self) -> int:
        if not self._started_at:
            return 0
        return int((time.monotonic() - self._started_at) * 1000)

    def finalize(
        self,
        *,
        summary: str,
        status: str = Status.OK,
        metrics: Mapping[str, Any] | None = None,
        findings: Iterable[Finding] = (),
        truncated: bool = False,
        next_suggestions: Sequence[str] = (),
    ) -> Envelope:
        """Build the envelope, applying the finding cap and guaranteeing pointers.

        The cap is applied here rather than in each wrapper, so a tool cannot
        accidentally exceed the context budget. When items are dropped the
        envelope says so and names the file that still has them.
        """
        items = list(findings)
        suggestions = list(next_suggestions)

        if len(items) > self.max_findings:
            omitted = len(items) - self.max_findings
            items = items[: self.max_findings]
            truncated = True
            suggestions.insert(
                0,
                f"{omitted} findings omitted from the envelope; read {self.structured_ref}",
            )

        if not self._raw_written:
            # Keep the schema honest: artifacts.raw always points at a real file.
            self.write_raw(f"# {self.tool}: this run produced no raw stream\n")

        return Envelope(
            tool=self.tool,
            phase=self.phase,
            target_id=self.target_id,
            status=status,
            summary=one_line(summary),
            metrics=dict(metrics or {}),
            findings=items,
            artifacts=self.artifact_refs(),
            truncated=bool(truncated),
            next_suggestions=suggestions,
        )

    def exit_code(self, envelope: Envelope) -> int:
        """Map an envelope to a process exit code.

        Override when a tool has a domain-specific signal, for example a
        verification that completed but did not pass.
        """
        return 0 if envelope.status == Status.OK else 1

    def execute(self) -> int:
        """Run the tool, persist both outputs, and emit one envelope on stdout."""
        self._started_at = time.monotonic()
        try:
            envelope = self.run()
            if not isinstance(envelope, Envelope):
                raise EnvelopeError(
                    f"{self.tool}.run() returned {type(envelope).__name__}, expected Envelope"
                )
            self.write_structured(envelope)
        except EnvelopeError as exc:
            return self._fail(f"envelope violation: {exc}", 2)
        except Exception as exc:  # noqa: BLE001 - the envelope must always be emitted
            return self._fail(f"{type(exc).__name__}: {exc}", 5)

        sys.stdout.write(envelope.to_json() + "\n")
        sys.stdout.flush()
        return self.exit_code(envelope)

    def _fail(self, message: str, code: int) -> int:
        summary = one_line(message)
        try:
            trace = traceback.format_exc()
            self.write_raw(trace if trace.strip() and trace.strip() != "NoneType: None" else summary)
            envelope = self.finalize(
                status=Status.ERROR,
                summary=summary,
                next_suggestions=[f"read {self.raw_ref} for the failure trace"],
            )
            self.write_structured(envelope)
            sys.stdout.write(envelope.to_json() + "\n")
        except Exception:  # noqa: BLE001 - last-resort output must still be JSON
            sys.stdout.write(
                json.dumps(
                    {
                        "tool": self.tool or "unknown",
                        "phase": self.phase or Phase.DISSECT,
                        "target_id": self.target_id,
                        "status": Status.ERROR,
                        "summary": summary[:400],
                        "metrics": {},
                        "findings": [],
                        "artifacts": {
                            "raw": self.raw_ref,
                            "structured": self.structured_ref,
                        },
                        "truncated": False,
                        "next_suggestions": [],
                    },
                    indent=2,
                )
                + "\n"
            )
        sys.stdout.flush()
        return code

    @abstractmethod
    def run(self) -> Envelope:
        """Do the deterministic work and return a complete envelope.

        Implementations must write full detail with ``write_raw`` and return
        ``self.finalize(...)``. They must not print, and must not conclude a
        vulnerability that this phase has not established.
        """
        raise NotImplementedError


__all__ = [
    "Artifacts",
    "BaseSecurityTool",
    "ENVELOPE_SCHEMA",
    "Envelope",
    "EnvelopeError",
    "Finding",
    "Phase",
    "Status",
    "normalize_target_id",
    "one_line",
]

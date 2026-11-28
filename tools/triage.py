#!/usr/bin/env python3
"""triage.py — Phase 1 (Dissect) artifact fingerprint.

Implements DESIGN.md §5. The output is the *artifact fingerprint*, split into the
three sections the design calls for:

  identity    format, size, sha256, mtime
  metadata    magic bytes, entropy, text/binary, scan coverage
  strings     categorized and scored, top-N per category

Per DESIGN.md §1 and §4 the model never receives the string dump. It receives
the envelope, where every category is a count plus at most ``--limit`` examples,
and a pointer (``reports/strings.txt``) to the full dump on disk.

For ELF artifacts the metadata step shells out to ``readelf -h -l -S -d -W
--dyn-syms`` and, when installed, ``checksec``. Their full output is written to
``reports/metadata.txt``; only normalized scalars (class, type, sections,
imports, NX/PIE/RELRO/canary) reach ``metrics``. When checksec is absent the
mitigations are derived from readelf, and the summary says so.

Usage
-----
    python3 tools/triage.py rea-workspace/crackme-01/input/crackme
    python3 tools/triage.py sample.apk --limit 40 --max-bytes 16777216

Reports are written to ``rea-workspace/<target-id>/reports/``:
    triage.json     the envelope
    strings.txt     the full categorized source strings (the raw artifact)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

try:  # imported as a package (tools.triage)
    from .base import (
        DEFAULT_WORKSPACE,
        BaseSecurityTool,
        Envelope,
        Finding,
        Phase,
        Status,
        normalize_target_id,
    )
except ImportError:  # executed as a script (python3 tools/triage.py)
    from base import (  # type: ignore[no-redef]
        DEFAULT_WORKSPACE,
        BaseSecurityTool,
        Envelope,
        Finding,
        Phase,
        Status,
        normalize_target_id,
    )

# --- limits ----------------------------------------------------------------

DEFAULT_MAX_BYTES = 8 * 1024 * 1024
MAX_RAW_LINES = 200_000
MIN_STRING_LEN = 6
UTF16_SCAN_BYTES = 2 * 1024 * 1024

MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
)

# --- categorization (DESIGN.md §5) ----------------------------------------
# Every pattern is case-insensitive and uses non-capturing groups only, so
# findall() returns whole matches rather than tuples.

CATEGORY_PATTERNS: dict[str, re.Pattern[str]] = {
    name: re.compile(pattern, re.IGNORECASE)
    for name, pattern in {
        "urls": r"https?://[^\s\"'<>\\]{4,}",
        "paths": r"(?:[A-Za-z]:\\|/(?:usr|etc|var|opt|home|tmp|bin|sbin|lib|proc)/)[^\s\"'<>]{2,}",
        "format_strings": r"%[-+0-9.#]*[diouxXeEfgGaAcspn]",
        "commands": r"\b(?:curl|wget|powershell|cmd\.exe|/bin/(?:ba)?sh|bash -c|nc -e|chmod \+x|eval\()",
        "crypto_const": r"\b(?:AES|RSA|SHA-?(?:1|256|512)|MD5|HMAC|DES|ECB|CBC|BEGIN [A-Z ]*PRIVATE KEY)\b",
        "base64_blobs": r"[A-Za-z0-9+/]{40,}={0,2}",
        "secrets_suspected": r"(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|api[_-]?key|secret[_-]?key|access[_-]?token|password\s*[:=])",
        "version_strings": r"\bv?\d+\.\d+(?:\.\d+){1,3}\b",
        "error_messages": r"\b(?:error|exception|failed|denied|invalid|panic|segfault)\b",
        "domains": r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|app|co|id|ru|cn|xyz|top|test|local|internal|example|gov|edu|info|biz|me|sh|cloud)\b",
        "ipv4": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    }.items()
}

# Some patterns are too common to be meaningful with a single hit.
MIN_MATCHES = {"format_strings": 2}

# Higher weight = surfaced first when a category is capped.
CATEGORY_WEIGHT = {
    "secrets_suspected": 3.0,
    "commands": 2.5,
    "urls": 2.0,
    "crypto_const": 1.8,
    "paths": 1.6,
    "domains": 1.4,
    "ipv4": 1.4,
    "error_messages": 1.2,
    "version_strings": 1.0,
    "format_strings": 1.0,
    "base64_blobs": 0.8,
}

FORMAT_LABELS = {
    "elf": "ELF",
    "pe": "PE",
    "macho": "Mach-O",
    "apk": "APK",
    "zip": "ZIP",
    "dex": "DEX",
    "gzip": "gzip",
    "bzip2": "bzip2",
    "xz": "xz",
    "javascript": "JavaScript",
    "text": "text",
    "unknown": "unknown",
}

NEXT_BY_FORMAT = {
    "elf": [
        "confirm mitigations with readelf -l and checksec (NX, PIE, RELRO, canary)",
        "decompile entry points with radare2 or Ghidra headless",
        "trace imported libc calls for unbounded copies",
    ],
    "pe": [
        "inspect imports for dangerous APIs (strcpy, system, CreateProcess)",
        "check DllCharacteristics for ASLR, DEP and CFG",
        "review resources for embedded executables",
    ],
    "macho": [
        "check code signing and hardened runtime flags",
        "inspect Objective-C/Swift metadata for entry points",
    ],
    "apk": [
        "decode with apktool and jadx into rea-workspace/<target-id>/input/",
        "enumerate exported components in AndroidManifest.xml",
        "verify the signing certificate and network security config",
    ],
    "dex": [
        "decompile with jadx and map classes to entry points",
    ],
    "zip": [
        "list archive members and hash each entry",
        "run triage recursively on extracted files",
    ],
    "javascript": [
        "extract API endpoints and check for source maps",
        "scan for hardcoded secrets and client-side authorization checks",
        "trace fetch/axios calls to their handlers",
    ],
    "text": [
        "identify the file's role before deeper analysis",
        "run triage on any referenced artifacts",
    ],
    "unknown": [
        "confirm the type with file(1) and binwalk",
        "run triage recursively on carved content",
    ],
}

ASCII_RE = re.compile(r"[\x20-\x7e]{%d,}" % MIN_STRING_LEN)


# --- helpers ---------------------------------------------------------------


def human_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{size} B"


# --- external metadata (readelf / checksec) --------------------------------

READELF_FALLBACKS = (
    r"C:\Program Files\Git\usr\bin\readelf.exe",
    r"C:\Program Files\Git\mingw64\bin\readelf.exe",
    "/usr/bin/readelf",
    "/usr/local/bin/readelf",
)
CHECKSEC_FALLBACKS = (
    "/usr/bin/checksec",
    "/usr/local/bin/checksec",
    r"C:\Program Files\Git\usr\bin\checksec",
)
METADATA_TIMEOUT = 30


def locate_binary(name: str, fallbacks: tuple[str, ...]) -> str | None:
    """Prefer PATH, then a short list of standard install locations."""
    found = shutil.which(name)
    if found:
        return found
    for candidate in fallbacks:
        if Path(candidate).is_file():
            return candidate
    return None


def run_command(
    argv: list[str], timeout: int = METADATA_TIMEOUT
) -> tuple[int, str, str, str | None]:
    """Run one non-interactive command with a list of arguments. Never a shell."""
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or "", None
    except subprocess.TimeoutExpired:
        return -1, "", "", f"timed out after {timeout}s"
    except OSError as exc:
        return -1, "", "", f"failed to launch: {exc}"


def _first(pattern: str, text: str, default: str | None = None) -> str | None:
    match = re.search(pattern, text, re.MULTILINE)
    return match.group(1).strip() if match else default


def parse_readelf(text: str) -> dict[str, object]:
    """Normalize ``readelf -h -l -S -d -W --dyn-syms`` into scalar metrics."""
    out: dict[str, object] = {}

    value = _first(r"^\s*Class:\s+(\S+)", text)
    if value:
        out["elf_class"] = value
    value = _first(r"^\s*Type:\s+(\S+)", text)
    if value:
        out["elf_type"] = value
    value = _first(r"^\s*Machine:\s+(.+?)\s*$", text)
    if value:
        out["elf_machine"] = value[:60]
    value = _first(r"^\s*Entry point address:\s+(\S+)", text)
    if value:
        out["elf_entry"] = value

    value = _first(r"Number of program headers:\s+(\d+)", text)
    if value:
        out["elf_segments"] = int(value)
    value = _first(r"Number of section headers:\s+(\d+)", text)
    if value:
        out["elf_sections"] = int(value)

    out["elf_needed"] = len(re.findall(r"\(NEEDED\)", text))
    out["elf_rpath"] = bool(re.search(r"\(RPATH\)", text))
    out["elf_runpath"] = bool(re.search(r"\(RUNPATH\)", text))

    symbol_import = re.compile(
        r"^\s*\d+:\s+[0-9a-fA-F]+\s+\d+\s+\S+\s+\S+\s+\S+\s+UND\s", re.MULTILINE
    )
    symbol_export = re.compile(
        r"^\s*\d+:\s+[0-9a-fA-F]+\s+\d+\s+(?:FUNC|OBJECT)\s+GLOBAL\s+DEFAULT\s+(?!UND)\S+",
        re.MULTILINE,
    )
    out["elf_imports"] = len(symbol_import.findall(text))
    out["elf_exports"] = len(symbol_export.findall(text))

    stack = re.search(
        r"GNU_STACK\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+0x[0-9a-f]+"
        r"\s+0x[0-9a-f]+\s+(\S+)",
        text,
        re.IGNORECASE,
    )
    if stack:
        out["nx"] = "off" if "E" in stack.group(1).upper() else "on"
    else:
        out["nx"] = "unknown"

    if re.search(r"GNU_RELRO", text):
        bind_now = bool(re.search(r"\(BIND_NOW\)", text)) or bool(
            re.search(r"FLAGS_1.*\bNOW\b", text)
        )
        out["relro"] = "full" if bind_now else "partial"
    else:
        out["relro"] = "none"

    elf_type = str(out.get("elf_type", ""))
    if elf_type == "DYN":
        out["pie"] = "on" if "INTERP" in text else "n/a"
    elif elf_type == "EXEC":
        out["pie"] = "off"
    else:
        out["pie"] = "unknown"

    out["canary"] = "on" if "__stack_chk_fail" in text else "unknown"
    return out


def _norm_onoff(value: object) -> str:
    text = str(value).strip().lower()
    if text in ("yes", "true", "enabled", "found", "on"):
        return "on"
    if text in ("no", "false", "disabled", "none", "off"):
        return "off"
    return "unknown"


def parse_checksec(text: str) -> dict[str, str]:
    """Normalize checksec text or JSON output into nx/pie/relro/canary strings."""
    out: dict[str, str] = {}

    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        payload = None

    if isinstance(payload, dict):
        relro = str(payload.get("relro", "")).strip().lower()
        if "full" in relro:
            out["relro"] = "full"
        elif "partial" in relro:
            out["relro"] = "partial"
        elif relro in ("no", "none"):
            out["relro"] = "none"
        for key in ("canary", "nx", "pie"):
            if key in payload:
                out[key] = _norm_onoff(payload[key])
        return out

    low = text.lower()
    if re.search(r"\bfull relro\b", low):
        out["relro"] = "full"
    elif re.search(r"\bpartial relro\b", low):
        out["relro"] = "partial"
    elif re.search(r"\bno relro\b", low):
        out["relro"] = "none"

    if "canary found" in low:
        out["canary"] = "off" if "no canary found" in low else "on"
    if "nx enabled" in low:
        out["nx"] = "on"
    elif "nx disabled" in low:
        out["nx"] = "off"
    if "pie enabled" in low:
        out["pie"] = "on"
    elif re.search(r"\bno pie\b", low):
        out["pie"] = "off"
    return out


def shannon_entropy(data: bytes) -> float:
    """Bits per byte, 0..8. Cheap single pass, no external dependency."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return entropy


def looks_text(sample: bytes) -> bool:
    if not sample:
        return False
    printable = sum(1 for byte in sample if byte in (9, 10, 13) or 32 <= byte <= 126)
    return printable / len(sample) >= 0.90


def is_apk(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as archive:
            return "AndroidManifest.xml" in archive.namelist()
    except (zipfile.BadZipFile, OSError):
        return False


def detect_format(path: Path, head: bytes) -> str:
    """Magic-first detection. The extension is only a tie-breaker for text."""
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"MZ"):
        return "pe"
    if head[:4] in MACHO_MAGICS:
        return "macho"
    if head.startswith(b"dex\n"):
        return "dex"
    if head.startswith(b"PK\x03\x04"):
        return "apk" if is_apk(path) else "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh"):
        return "bzip2"
    if head.startswith(b"\xfd7zXZ"):
        return "xz"
    if looks_text(head):
        return "javascript" if path.suffix.lower() in (".js", ".mjs", ".cjs") else "text"
    return "unknown"


def utf16le_strings(data: bytes) -> list[str]:
    """Recover ASCII strings stored as UTF-16LE (common in PE resources)."""
    found: list[str] = []
    index = 0
    limit = len(data) - 1
    while index < limit:
        if 0x20 <= data[index] <= 0x7E and data[index + 1] == 0x00:
            start = index
            while (
                index < limit
                and 0x20 <= data[index] <= 0x7E
                and data[index + 1] == 0x00
            ):
                index += 2
            if (index - start) // 2 >= MIN_STRING_LEN:
                found.append(data[start:index:2].decode("ascii", errors="replace"))
        else:
            index += 1
    return found


def extract_strings(data: bytes, *, include_utf16: bool) -> list[str]:
    text = data.decode("latin-1", errors="replace")
    found = ASCII_RE.findall(text)
    if include_utf16:
        found.extend(utf16le_strings(data[:UTF16_SCAN_BYTES]))
    # Deduplicate while preserving first-seen order.
    return list(dict.fromkeys(found))


def score_string(category: str, value: str) -> float:
    weight = CATEGORY_WEIGHT.get(category, 1.0)
    return weight + min(len(value), 160) / 160.0


def categorize(
    strings: list[str], limit: int
) -> tuple[dict[str, list[str]], dict[str, int]]:
    """Bucket strings by category, keep the top-N per bucket, count all hits."""
    buckets: dict[str, list[str]] = {name: [] for name in CATEGORY_PATTERNS}
    counts: dict[str, int] = {name: 0 for name in CATEGORY_PATTERNS}

    for value in strings:
        for name, pattern in CATEGORY_PATTERNS.items():
            matches = pattern.findall(value)
            if len(matches) < MIN_MATCHES.get(name, 1):
                continue
            counts[name] += 1
            buckets[name].append(value)

    for name, values in buckets.items():
        values.sort(key=lambda item: score_string(name, item), reverse=True)
        del values[limit:]

    return buckets, counts


def derive_target_id(path: Path) -> str:
    """Prefer rea-workspace/<target-id>/input/<artifact> as the source of the id."""
    parts = path.parts
    if "input" in parts:
        index = parts.index("input")
        if index > 0:
            return normalize_target_id(parts[index - 1])
    return normalize_target_id(path.stem or path.name)


# --- tool ------------------------------------------------------------------


class TriageTool(BaseSecurityTool):
    """Phase 1: identify the artifact and index it. Concludes nothing."""

    tool = "triage"
    phase = Phase.DISSECT
    raw_name = "strings.txt"  # DESIGN.md §5: full dump goes to reports/strings.txt

    def __init__(
        self,
        artifact: str | Path,
        *,
        workspace: str | Path = DEFAULT_WORKSPACE,
        target_id: str | None = None,
        limit: int = 25,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        path = Path(artifact).expanduser()
        if not path.is_absolute():
            path = (Path.cwd() / path).resolve()
        self.artifact_path = path
        self.limit = max(1, min(int(limit), 200))
        self.max_bytes = max(1, int(max_bytes))
        super().__init__(target_id or derive_target_id(path), workspace=workspace)

    # -- Phase 1 steps ------------------------------------------------------

    def _read_and_hash(self) -> tuple[bytes, str]:
        """Single pass: hash the whole file, retain at most max_bytes for analysis."""
        digest = hashlib.sha256()
        retained = bytearray()
        with self.artifact_path.open("rb") as handle:
            while True:
                chunk = handle.read(1 << 20)
                if not chunk:
                    break
                digest.update(chunk)
                if len(retained) < self.max_bytes:
                    retained.extend(chunk[: self.max_bytes - len(retained)])
        return bytes(retained), digest.hexdigest()

    def _identity(self, size: int, sha256: str, fmt: str) -> dict[str, object]:
        return {
            "name": self.artifact_path.name,
            "format": fmt,
            "size_bytes": size,
            "sha256": sha256,
            "modified_utc": datetime.fromtimestamp(
                self.artifact_path.stat().st_mtime, tz=timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    def _metadata(
        self, fmt: str
    ) -> tuple[dict[str, object], str, list[str], list[str]]:
        """Run readelf/checksec on an ELF and return normalized metadata.

        Returns ``(metrics, raw_text, sources, warnings)``. ``raw_text`` is the
        full command output and belongs on disk, never in the envelope.
        """
        if fmt != "elf":
            return {}, "", [], []

        readelf = locate_binary("readelf", READELF_FALLBACKS)
        checksec = locate_binary("checksec", CHECKSEC_FALLBACKS)
        metrics: dict[str, object] = {}
        sources: list[str] = []
        warnings: list[str] = []
        sections: list[str] = [
            "# caecilia-security triage metadata",
            f"# artifact: {self.artifact_path}",
            f"# format: {fmt}",
        ]

        if readelf:
            code, out, err, error = run_command(
                [
                    readelf,
                    "-h",
                    "-l",
                    "-S",
                    "-d",
                    "-W",
                    "--dyn-syms",
                    str(self.artifact_path),
                ]
            )
            suffix = f", {error}" if error else ""
            sections.append(f"\n# readelf: {readelf} (exit {code}{suffix})")
            if out:
                sections.append(out.rstrip())
            if err.strip():
                sections.append("# readelf stderr:\n" + err.rstrip())
            if code == 0 and out:
                metrics.update(parse_readelf(out))
                sources.append("readelf")
            else:
                warnings.append(error or f"readelf exited {code}")
        else:
            sections.append("\n# readelf: not found")
            warnings.append("readelf not installed")

        if checksec:
            code, out, err, error = run_command(
                [checksec, "--file=" + str(self.artifact_path)]
            )
            if code != 0 or not out.strip():
                # Some builds only expose machine output through --output=json.
                code, out, err, error = run_command(
                    [checksec, "--output=json", "--file=" + str(self.artifact_path)]
                )
            suffix = f", {error}" if error else ""
            sections.append(f"\n# checksec: {checksec} (exit {code}{suffix})")
            if out:
                sections.append(out.rstrip())
            if err.strip():
                sections.append("# checksec stderr:\n" + err.rstrip())
            parsed = parse_checksec(out) if out else {}
            if parsed:
                metrics.update(parsed)
                sources.append("checksec")
            else:
                warnings.append(error or f"checksec exited {code} without parseable output")
        else:
            sections.append("\n# checksec: not found")

        if metrics:
            sections.append("\n# derived")
            for key in ("nx", "pie", "relro", "canary", "elf_imports", "elf_exports"):
                if key in metrics:
                    sections.append(f"# {key}: {metrics[key]}")
            if "checksec" not in sources:
                warnings.append("mitigations derived from readelf; checksec unavailable")

        return metrics, "\n".join(sections) + "\n", sources, warnings

    def _write_string_dump(
        self,
        identity: dict[str, object],
        strings: list[str],
        buckets: dict[str, list[str]],
        counts: dict[str, int],
    ) -> bool:
        """Write the full dump. Returns True if the line cap was hit."""
        capped = len(strings) > MAX_RAW_LINES
        header = [
            "# caecilia-security triage: full string dump",
            f"# artifact: {self.artifact_path}",
            f"# sha256: {identity['sha256']}",
            f"# format: {identity['format']}",
            f"# strings: {len(strings)} unique, {sum(counts.values())} categorized hits",
            "# categories: " + ", ".join(f"{name}={counts[name]}" for name in counts),
            f"# lines_written: {min(len(strings), MAX_RAW_LINES)}",
            "#",
        ]
        body = strings[:MAX_RAW_LINES]
        self.write_raw("\n".join(header + body) + "\n")
        return capped

    def run(self) -> Envelope:
        path = self.artifact_path

        if not path.exists():
            return self.finalize(
                status=Status.ERROR,
                summary=f"artifact not found: {path}",
                next_suggestions=[
                    "place the artifact in rea-workspace/<target-id>/input/ and retry"
                ],
            )
        if not path.is_file():
            return self.finalize(
                status=Status.ERROR,
                summary=f"not a regular file: {path}",
                next_suggestions=["pass a file, not a directory or device"],
            )

        size = path.stat().st_size
        if size == 0:
            return self.finalize(
                status=Status.PARTIAL,
                summary=f"artifact is empty (0 bytes): {path.name}",
                metrics={"size_bytes": 0, "bytes_scanned": 0},
                next_suggestions=["verify the artifact was copied correctly"],
            )

        data, sha256 = self._read_and_hash()
        fmt = detect_format(path, data[:4096])
        identity = self._identity(size, sha256, fmt)

        entropy = shannon_entropy(data)
        strings = extract_strings(data, include_utf16=fmt in ("pe", "macho"))
        buckets, counts = categorize(strings, self.limit)
        dump_capped = self._write_string_dump(identity, strings, buckets, counts)

        metadata_metrics, metadata_raw, metadata_sources, metadata_warnings = self._metadata(fmt)
        if metadata_raw:
            metadata_ref = self.write_aux("metadata.txt", metadata_raw)
            metadata_metrics["metadata_ref"] = metadata_ref
        metadata_metrics["metadata_sources"] = "+".join(metadata_sources) or "none"

        # Phase 1 reports observations, never vulnerabilities (R1).
        findings: list[Finding] = []
        if (
            entropy >= 7.2
            and len(data) >= 4096
            and fmt not in ("zip", "apk", "gzip", "bzip2", "xz")
        ):
            findings.append(
                Finding(
                    id="T-001",
                    kind="high_entropy",
                    detail=(
                        f"Entropy {entropy:.2f} bits/byte over {len(data)} bytes; possible "
                        "packing or encryption. Confirm with binwalk and section analysis "
                        "before treating it as a finding."
                    ),
                    confidence=0.55,
                    evidence_ref="reports/triage.json#metrics.entropy_bits_per_byte",
                )
            )

        truncated = len(data) < size or dump_capped or any(
            counts[name] > self.limit for name in counts
        )

        top_categories = sorted(
            ((name, count) for name, count in counts.items() if count),
            key=lambda item: item[1],
            reverse=True,
        )[:3]
        category_summary = (
            ", ".join(f"{count} {name}" for name, count in top_categories) or "none"
        )
        coverage = "" if len(data) >= size else " (prefix scanned)"
        hardening = ""
        if "nx" in metadata_metrics:
            hardening = (
                f", NX {metadata_metrics['nx']}, PIE {metadata_metrics['pie']}, "
                f"RELRO {metadata_metrics['relro']}, canary {metadata_metrics['canary']}"
            )
        summary = (
            f"{FORMAT_LABELS.get(fmt, fmt.upper())}, {human_size(size)}{hardening}, "
            f"sha256 {sha256[:12]}..., entropy {entropy:.2f} bits/byte, "
            f"{len(strings)} unique strings{coverage} ({category_summary}). "
            "Dissect only: no vulnerability conclusions."
        )

        metrics: dict[str, object] = {
            "size_bytes": size,
            "bytes_scanned": len(data),
            "entropy_bits_per_byte": round(entropy, 3),
            "string_count": len(strings),
            "categorized_hits": sum(counts.values()),
            "scan_ms": self.elapsed_ms(),
            "sha256": sha256,
        }
        for name, count in counts.items():
            metrics[f"strings_{name}"] = count
        metrics.update(metadata_metrics)

        suggestions = list(NEXT_BY_FORMAT.get(fmt, NEXT_BY_FORMAT["unknown"]))
        if metadata_metrics.get("metadata_ref"):
            suggestions.insert(
                0,
                f"read {metadata_metrics['metadata_ref']} for sections, imports, and mitigations",
            )
        if fmt == "elf" and "readelf" not in metadata_sources:
            suggestions.insert(
                0,
                "install binutils (readelf) to map sections, imports, and mitigations",
            )
        if truncated:
            suggestions.append(f"detail beyond the envelope is in {self.raw_ref}")
        if findings:
            suggestions.append("validate the entropy observation before Phase 2")

        return self.finalize(
            summary=summary,
            metrics=metrics,
            findings=findings,
            truncated=truncated,
            next_suggestions=suggestions[:4],
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="triage.py",
        description=(
            "Phase 1 (Dissect) artifact fingerprint. Emits the normalized "
            "caecilia-security envelope; full detail goes to the reports directory."
        ),
    )
    parser.add_argument("artifact", help="Path to the file to fingerprint")
    parser.add_argument(
        "--workspace",
        default=str(DEFAULT_WORKSPACE),
        help="Workspace root (default: rea-workspace)",
    )
    parser.add_argument(
        "--target-id",
        help="Override the target id; defaults to the input/ parent or the file stem",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=25,
        help="Maximum strings retained per category in the envelope (default: 25)",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_BYTES,
        help=f"Bytes retained for analysis (default: {DEFAULT_MAX_BYTES})",
    )
    args = parser.parse_args(argv)

    tool = TriageTool(
        args.artifact,
        workspace=args.workspace,
        target_id=args.target_id,
        limit=args.limit,
        max_bytes=args.max_bytes,
    )
    return tool.execute()


if __name__ == "__main__":
    sys.exit(main())

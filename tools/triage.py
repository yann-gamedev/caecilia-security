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

PE/CLI and classic ZIP directories use bounded passive stdlib readers. Metadata
contains declarations and coverage warnings, not execution or signature claims.
APK/JAR/IPA labels are path hints; member bytes are never decompressed/extracted.
ASAR and ZIP64 are not supported. Independently implemented from format layouts;
REA reference docs at commit 76e319b80fe207f05b6558053a8f66264680820d inspired
summary-first reporting and explicit partial coverage, not parser code reuse.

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
import struct
import subprocess
import sys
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
PE_MAX_SECTIONS = 96
PE_MAX_IMPORT_DLLS = 128
PE_MAX_IMPORT_SYMBOLS = 2048
PE_MAX_STREAMS = 32
ARCHIVE_MAX_ENTRIES = 4096
ARCHIVE_MAX_DIRECTORY_BYTES = 8 * 1024 * 1024
ARCHIVE_MAX_NAME_CHARS = 1024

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
    "jar": "JAR (path hint)",
    "ipa": "IPA (path hint)",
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
        "confirm static mitigations with trusted installed readelf/checksec under enforced sandbox limits",
        "inspect entry points with trusted installed radare2/Ghidra under enforced sandbox limits",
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
        "inspect reports/metadata.txt for bounded ZIP inventory and unverified APK path hints",
        "plan decoding with trusted installed apktool/jadx under enforced sandbox limits into scratch, never input/",
        "inspect manifest and signing declarations with trusted installed passive providers under enforced sandbox limits",
    ],
    "dex": [
        "inspect classes with trusted installed jadx under enforced sandbox limits; use scratch for decoded output",
    ],
    "zip": [
        "inspect reports/metadata.txt for bounded directory inventory; member bytes and CRCs remain unverified",
        "plan bounded member inspection or extraction only with trusted installed providers under enforced scratch sandbox",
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
        "confirm type with trusted installed passive file/binwalk providers under enforced sandbox limits",
        "plan bounded carving only under enforced scratch sandbox; never execute artifact content",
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


def _range(data: bytes, offset: int, size: int) -> bytes:
    if offset < 0 or size < 0 or offset > len(data) - size:
        raise ValueError(f"unavailable byte range offset={offset} size={size}")
    return data[offset:offset + size]


def _unpack(fmt: str, data: bytes, offset: int) -> tuple:
    return struct.unpack(fmt, _range(data, offset, struct.calcsize(fmt)))


def inspect_pe(data: bytes) -> tuple[dict[str, object], dict[str, object], list[str]]:
    """Bounded prefix-only PE/CLI observations, never loader or execution evidence."""
    metrics: dict[str, object] = {}
    warnings: list[str] = []
    report: dict[str, object] = {
        "scope": "retained artifact prefix; static declarations only",
        "limits": {"sections": PE_MAX_SECTIONS, "import_dlls": PE_MAX_IMPORT_DLLS,
                   "import_symbols": PE_MAX_IMPORT_SYMBOLS, "cli_streams": PE_MAX_STREAMS},
        "limitations": ["No resource decoding, signature verification, CIL or managed table decoding; absent imports do not prove absence of dynamic loading."],
        "sections": [], "imports": [], "cli": None,
    }
    try:
        if _range(data, 0, 2) != b"MZ":
            raise ValueError("missing DOS MZ signature")
        pe = _unpack("<I", data, 0x3c)[0]
        if pe < 64 or _range(data, pe, 4) != b"PE\0\0":
            raise ValueError("invalid PE signature or DOS header offset")
        machine, count, stamp, _, _, opt_size, characteristics = _unpack("<HHIIIHH", data, pe + 4)
        metrics.update(pe_machine=f"0x{machine:04x}", pe_sections=count)
        opt = pe + 24
        optional = _range(data, opt, opt_size)
        magic = _unpack("<H", optional, 0)[0]
        if magic not in (0x10b, 0x20b):
            raise ValueError("unsupported PE optional-header magic")
        plus = magic == 0x20b
        directory_offset = 112 if plus else 96
        _range(optional, 0, directory_offset)
        entry = _unpack("<I", optional, 16)[0]
        image_base = _unpack("<Q" if plus else "<I", optional, 24 if plus else 28)[0]
        header_size = _unpack("<I", optional, 60)[0]
        subsystem, dll_flags = _unpack("<HH", optional, 68)
        directory_count = _unpack("<I", optional, directory_offset - 4)[0]
        if directory_count > (opt_size - directory_offset) // 8:
            raise ValueError("data directory count exceeds optional-header capacity")
        metrics.update(pe_class="PE32+" if plus else "PE32", pe_entry_rva=f"0x{entry:x}",
                       pe_aslr=bool(dll_flags & 0x40), pe_dep=bool(dll_flags & 0x100),
                       pe_cfg=bool(dll_flags & 0x4000))
        report["header"] = {"pe_offset": pe, "machine": machine, "timestamp_raw": stamp,
                            "characteristics": characteristics, "dll_characteristics": dll_flags,
                            "subsystem": subsystem, "image_base": image_base, "size_of_headers": header_size}
        table = opt + opt_size
        if count > PE_MAX_SECTIONS:
            raise ValueError(f"section count exceeds {PE_MAX_SECTIONS}")
        _range(data, table, count * 40)
        if header_size < table + count * 40 or header_size > len(data):
            raise ValueError("SizeOfHeaders does not cover section table within retained bytes")
        sections = report["sections"]
        for index in range(count):
            pos = table + index * 40
            name, vsize, rva, raw_size, raw = _unpack("<8sIIII", data, pos)
            flags = _unpack("<I", data, pos + 36)[0]
            sections.append({"name": name.rstrip(b"\0").decode("ascii", "replace"),
                             "header_offset": pos, "rva": rva, "virtual_size": vsize,
                             "offset": raw, "size": raw_size, "characteristics": flags,
                             "bytes_available": raw <= len(data) and raw_size <= len(data) - raw})
            if raw_size and (raw < header_size or raw > len(data) or raw_size > len(data) - raw):
                warnings.append(f"section {index}: raw range overlaps headers or exceeds retained bytes")

        def mapped(rva: int, size: int) -> int:
            candidates = []
            if rva < header_size and size <= header_size - rva:
                candidates.append(rva)
            for section in sections:
                delta = rva - section["rva"]
                if 0 <= delta < max(section["virtual_size"], section["size"]) and size <= section["size"] - delta:
                    candidates.append(section["offset"] + delta)
            if len(candidates) != 1:
                raise ValueError(f"unmapped or ambiguous RVA 0x{rva:x} size={size}")
            _range(data, candidates[0], size)
            return candidates[0]

        def directory(index: int) -> tuple[int, int]:
            if index >= directory_count:
                return 0, 0
            return _unpack("<II", optional, directory_offset + index * 8)

        def cstring(rva: int) -> str:
            value = bytearray()
            for delta in range(256):
                byte = data[mapped(rva + delta, 1)]
                if byte == 0:
                    return value.decode("ascii", "replace")
                value.append(byte)
            raise ValueError("PE string exceeds 255 bytes")

        imports = report["imports"]
        symbols = 0
        try:
            import_rva, import_size = directory(1)
            if bool(import_rva) != bool(import_size):
                raise ValueError("incomplete import data directory")
            if import_rva:
                mapped(import_rva, import_size)
                terminated = False
                for index in range(min(import_size // 20, PE_MAX_IMPORT_DLLS + 1)):
                    pos = mapped(import_rva + index * 20, 20)
                    fields = _unpack("<IIIII", data, pos)
                    if not any(fields):
                        terminated = True
                        break
                    if index == PE_MAX_IMPORT_DLLS:
                        break
                    lookup, _, _, name_rva, first_thunk = fields
                    item = {"dll": cstring(name_rva), "descriptor_offset": pos, "symbols": []}
                    imports.append(item)
                    thunk_rva = lookup or first_thunk
                    width = 8 if plus else 4
                    while True:
                        value = _unpack("<Q" if plus else "<I", data, mapped(thunk_rva, width))[0]
                        if not value:
                            break
                        if symbols >= PE_MAX_IMPORT_SYMBOLS:
                            raise ValueError(f"import symbol limit {PE_MAX_IMPORT_SYMBOLS} reached")
                        symbol = {"ordinal": value & 0xffff} if value & (1 << (width * 8 - 1)) else {"name": cstring(value + 2)}
                        item["symbols"].append(symbol)
                        symbols += 1
                        thunk_rva += width
                if not terminated:
                    raise ValueError("import descriptors unterminated or inventory cap reached")
        except ValueError as exc:
            warnings.append(f"imports: {exc}")
        metrics.update(pe_import_dlls=len(imports), pe_import_symbols=symbols)
        try:
            cli_rva, cli_size = directory(14)
            metrics["pe_cli_declared"] = bool(cli_rva or cli_size)
            if cli_rva or cli_size:
                metrics["dotnet_metadata"] = "unavailable"
                if not cli_rva or cli_size < 72:
                    raise ValueError("CLI directory shorter than 72-byte header")
                cli = mapped(cli_rva, cli_size)
                cb, major, minor, metadata_rva, metadata_size, flags, token = _unpack("<IHHIIII", data, cli)
                if cb < 72 or cb > cli_size:
                    raise ValueError("CLI header size outside directory")
                report["cli"] = {"offset": cli, "runtime": f"{major}.{minor}", "flags": flags,
                                 "entry_point_kind": "native-rva" if flags & 0x10 else "metadata-token",
                                 "entry_point": token, "metadata_rva": metadata_rva, "metadata_size": metadata_size}
                root = mapped(metadata_rva, metadata_size)
                metadata = _range(data, root, metadata_size)
                if _range(metadata, 0, 4) != b"BSJB":
                    raise ValueError("invalid CLI metadata BSJB signature")
                version_size = _unpack("<I", metadata, 12)[0]
                if version_size > 256:
                    raise ValueError("CLI version string exceeds 256 bytes")
                version = _range(metadata, 16, version_size).rstrip(b"\0").decode("ascii", "replace")
                pos = (16 + version_size + 3) & ~3
                _, stream_count = _unpack("<HH", metadata, pos)
                if stream_count > PE_MAX_STREAMS:
                    raise ValueError(f"CLI stream count exceeds {PE_MAX_STREAMS}")
                pos += 4
                streams = []
                for _ in range(stream_count):
                    offset, length = _unpack("<II", metadata, pos)
                    name_start = pos + 8
                    end = metadata.find(b"\0", name_start, name_start + 32)
                    if end < 0:
                        raise ValueError("unterminated CLI stream name")
                    name = metadata[name_start:end].decode("ascii", "replace")
                    _range(metadata, offset, length)
                    streams.append({"name": name, "offset": root + offset, "size": length})
                    pos = (end + 4) & ~3
                if any(item["offset"] < root + pos for item in streams if item["size"]):
                    raise ValueError("CLI stream overlaps metadata header")
                stream_names = [item["name"] for item in streams]
                if len(set(stream_names)) != len(stream_names):
                    raise ValueError("duplicate CLI stream names leave metadata ambiguous")
                ranges = sorted((item["offset"], item["offset"] + item["size"]) for item in streams if item["size"])
                if any(right[0] < left[1] for left, right in zip(ranges, ranges[1:])):
                    raise ValueError("overlapping CLI stream ranges")
                report["cli"] = {"offset": cli, "runtime": f"{major}.{minor}", "flags": flags,
                                 "entry_point_kind": "native-rva" if flags & 0x10 else "metadata-token",
                                 "entry_point": token, "metadata_offset": root, "metadata_size": metadata_size,
                                 "version": version, "streams": streams,
                                 "strong_name_signed_flag": bool(flags & 8)}
                metrics.update(dotnet_metadata="root-observed", dotnet_streams=stream_count)
        except ValueError as exc:
            warnings.append(f"CLI: {exc}")
    except ValueError as exc:
        warnings.append(f"PE: {exc}")
    report["warnings"] = warnings
    report["coverage"] = "partial" if warnings else "complete-within-scope"
    return metrics, report, warnings


def unsafe_archive_path(name: str) -> bool:
    """Names stay data, never filesystem destinations; flag portable escape forms."""
    normalized = name.replace("\\", "/")
    return (not name or normalized.startswith("/") or ":" in normalized
            or ".." in normalized.split("/") or any(ord(char) < 32 for char in name))


def inspect_zip(path: Path) -> tuple[dict[str, object], dict[str, object], list[str]]:
    """Read classic ZIP directory only; never decompress, extract, or trust payloads."""
    warnings: list[str] = []
    entries: list[dict[str, object]] = []
    report: dict[str, object] = {
        "scope": "ZIP central-directory declarations only; payload bytes and CRCs unverified",
        "limits": {"entries": ARCHIVE_MAX_ENTRIES, "directory_bytes": ARCHIVE_MAX_DIRECTORY_BYTES,
                   "name_chars": ARCHIVE_MAX_NAME_CHARS},
        "limitations": ["No extraction, decompression, signature verification, nested archive traversal or manifest decoding; ZIP64 and multi-disk ZIP unsupported."],
        "entries": entries,
    }
    metrics: dict[str, object] = {"archive_kind": "zip", "archive_entries_listed": 0}
    names: set[str] = set()
    unsafe = encrypted = symlinks = duplicates = compressed = uncompressed = 0
    try:
        with path.open("rb") as handle:
            size = handle.seek(0, 2)
            tail_start = max(0, size - 65557)
            handle.seek(tail_start)
            tail = handle.read(65557)
            end = tail.rfind(b"PK\x05\x06")
            while end >= 0:
                if end + 22 <= len(tail) and end + 22 + _unpack("<H", tail, end + 20)[0] == len(tail):
                    break
                end = tail.rfind(b"PK\x05\x06", 0, end)
            if end < 0:
                raise ValueError("missing valid ZIP end-of-central-directory record")
            disk, cd_disk, disk_count, count, cd_size, cd_offset, _ = _unpack("<HHHHIIH", tail, end + 4)
            metrics["archive_entries_declared"] = count
            if disk or cd_disk or disk_count != count:
                raise ValueError("multi-disk ZIP unsupported")
            if count == 0xffff or cd_size == 0xffffffff or cd_offset == 0xffffffff:
                raise ValueError("ZIP64 unsupported")
            cd_end = cd_offset + cd_size
            if cd_end != tail_start + end or cd_offset > size:
                raise ValueError("invalid ZIP directory range; prefixed ZIP unsupported")
            if count > ARCHIVE_MAX_ENTRIES or cd_size > ARCHIVE_MAX_DIRECTORY_BYTES:
                warnings.append("ZIP directory inventory capped; package absence unknown")
            handle.seek(cd_offset)
            consumed = 0
            for _ in range(min(count, ARCHIVE_MAX_ENTRIES)):
                if consumed + 46 > min(cd_size, ARCHIVE_MAX_DIRECTORY_BYTES):
                    raise ValueError("ZIP directory byte limit or truncated record")
                fixed = handle.read(46)
                if len(fixed) != 46 or fixed[:4] != b"PK\x01\x02":
                    raise ValueError("invalid ZIP central-directory signature")
                fields = _unpack("<6H3I5H2I", fixed, 4)
                made, _, flags, method, _, _, crc, csize, usize, nlen, xlen, clen, start_disk, _, attrs, local = fields
                record_size = 46 + nlen + xlen + clen
                if consumed + record_size > min(cd_size, ARCHIVE_MAX_DIRECTORY_BYTES):
                    raise ValueError("ZIP member declaration exceeds directory budget")
                if start_disk or local >= cd_offset or csize == 0xffffffff or usize == 0xffffffff or local == 0xffffffff:
                    raise ValueError("invalid ZIP member offset, multi-disk or ZIP64 entry")
                name_bytes = handle.read(nlen)
                if len(name_bytes) != nlen:
                    raise ValueError("truncated ZIP member name")
                try:
                    name = name_bytes.decode("utf-8" if flags & 0x800 else "cp437")
                except UnicodeDecodeError as exc:
                    raise ValueError("invalid UTF-8 ZIP member name") from exc
                handle.seek(xlen + clen, 1)
                resume = handle.tell()
                if local + 30 > cd_offset:
                    raise ValueError("ZIP local header overlaps directory")
                handle.seek(local)
                local_header = handle.read(30)
                if len(local_header) != 30 or local_header[:4] != b"PK\x03\x04":
                    raise ValueError("invalid ZIP local-header signature")
                local_name_len, local_extra_len = _unpack("<HH", local_header, 26)
                if local + 30 + local_name_len + local_extra_len + csize > cd_offset:
                    raise ValueError("ZIP declared payload extends into directory")
                handle.seek(resume)
                consumed += record_size
                is_unsafe = unsafe_archive_path(name)
                is_symlink = made >> 8 == 3 and (attrs >> 16) & 0xf000 == 0xa000
                duplicate = name in names
                names.add(name)
                unsafe += is_unsafe
                encrypted += bool(flags & 1)
                symlinks += is_symlink
                duplicates += duplicate
                compressed += csize
                uncompressed += usize
                if len(name) > ARCHIVE_MAX_NAME_CHARS:
                    warnings.append("ZIP member name truncated in report")
                entries.append({"name": name[:ARCHIVE_MAX_NAME_CHARS], "name_truncated": len(name) > ARCHIVE_MAX_NAME_CHARS,
                                "compressed_size": csize, "size": usize, "method": method, "crc32": f"{crc:08x}",
                                "local_header_offset": local, "encrypted": bool(flags & 1), "symlink": is_symlink,
                                "unsafe_path": is_unsafe, "duplicate": duplicate})
            if len(entries) == count and consumed != cd_size:
                raise ValueError("ZIP directory size does not match entry records")
    except (OSError, ValueError) as exc:
        warnings.append(f"ZIP: {exc}")
    safe_names = {name for name in names if not unsafe_archive_path(name)}
    kind = "zip"
    if "AndroidManifest.xml" in safe_names:
        kind = "apk"
    elif any(re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", name) for name in safe_names):
        kind = "ipa"
    elif "META-INF/MANIFEST.MF" in safe_names or any(name.endswith(".class") for name in safe_names):
        kind = "jar"
    metrics.update(archive_kind=kind, archive_entries_listed=len(entries), archive_unsafe_paths=unsafe,
                   archive_encrypted=encrypted, archive_symlinks=symlinks, archive_duplicates=duplicates,
                   archive_compressed_bytes=compressed, archive_uncompressed_bytes=uncompressed)
    warnings = list(dict.fromkeys(warnings))
    report.update(package_hint=kind, coverage="partial" if warnings else "complete-within-scope", warnings=warnings)
    return metrics, report, warnings


def is_apk(path: Path) -> bool:
    return inspect_zip(path)[0]["archive_kind"] == "apk"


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
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return str(inspect_zip(path)[0]["archive_kind"])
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
        self, fmt: str, data: bytes = b""
    ) -> tuple[dict[str, object], str, list[str], list[str]]:
        """Run readelf/checksec on an ELF and return normalized metadata.

        Returns ``(metrics, raw_text, sources, warnings)``. ``raw_text`` is the
        full command output and belongs on disk, never in the envelope.
        """
        if fmt == "pe" or fmt in ("zip", "apk", "jar", "ipa"):
            metrics, report, warnings = inspect_pe(data) if fmt == "pe" else inspect_zip(self.artifact_path)
            source = "stdlib-pe" if fmt == "pe" else "stdlib-zip-directory"
            return metrics, json.dumps(report, indent=2, ensure_ascii=True) + "\n", [source], warnings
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

        metadata_metrics, metadata_raw, metadata_sources, metadata_warnings = self._metadata(fmt, data)
        if metadata_raw:
            metadata_ref = self.write_aux("metadata.txt", metadata_raw)
            metadata_metrics["metadata_ref"] = metadata_ref
        metadata_metrics["metadata_sources"] = "+".join(metadata_sources) or "none"

        # Phase 1 reports observations, never vulnerabilities (R1).
        findings: list[Finding] = []
        if (
            entropy >= 7.2
            and len(data) >= 4096
            and fmt not in ("zip", "apk", "jar", "ipa", "gzip", "bzip2", "xz")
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

        passive_incomplete = bool(metadata_warnings) and fmt in ("pe", "zip", "apk", "jar", "ipa")
        truncated = passive_incomplete or len(data) < size or dump_capped or any(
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
        if passive_incomplete:
            summary += " Metadata partial; read reports/metadata.txt for limits and parse issues."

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

        suggestions = list(NEXT_BY_FORMAT.get(fmt, NEXT_BY_FORMAT["zip"] if fmt in ("jar", "ipa") else NEXT_BY_FORMAT["unknown"]))
        if metadata_metrics.get("metadata_ref"):
            topic = "archive inventory, package hints, and coverage" if fmt in ("zip", "apk", "jar", "ipa") else "sections, imports, and mitigations"
            suggestions.insert(0, f"read {metadata_metrics['metadata_ref']} for {topic}")
        if fmt == "elf" and "readelf" not in metadata_sources:
            suggestions.insert(
                0,
                "use trusted installed readelf under enforced sandbox limits; unavailable provider leaves ELF metadata unknown",
            )
        if truncated:
            suggestions.append(f"detail beyond the envelope is in {self.raw_ref}")
        if findings:
            suggestions.append("validate the entropy observation before Phase 2")

        return self.finalize(
            summary=summary,
            status=Status.PARTIAL if passive_incomplete else Status.OK,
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

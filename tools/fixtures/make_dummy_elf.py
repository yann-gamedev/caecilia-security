#!/usr/bin/env python3
"""make_dummy_elf.py — deterministic ELF64 fixture for triage.py.

This is not a runnable program. It is a structurally valid ELF64 header with a
single PT_LOAD segment whose payload carries strings chosen to exercise every
triage category: URLs, domains, IPv4, paths, a format string, a shell command,
a fake credential, a version, and an error message.

Use it to verify:
  * format detection (``elf``, not ``unknown``)
  * categorized string extraction and top-N scoring
  * ``reports/strings.txt`` and ``reports/triage.json`` pointers
  * the ``high_entropy`` observation with ``--packed``

The embedded credential is the AWS documentation example, not a live key.

Usage
-----
    python3 tools/fixtures/make_dummy_elf.py
    python3 tools/fixtures/make_dummy_elf.py --packed --out /tmp/crackme-packed
"""

from __future__ import annotations

import argparse
import random
import struct
from pathlib import Path

DEFAULT_OUT = Path("rea-workspace") / "crackme-01" / "input" / "crackme"

# Chosen so that every category in triage.CATEGORY_PATTERNS fires at least once.
STRINGS = [
    "https://api.internal.example.test/v1/login",
    "https://cdn.example.test/assets/app.js",
    "AKIAIOSFODNN7EXAMPLE",
    "/usr/local/etc/caecilia.conf",
    "/etc/passwd",
    "%s%s%n",
    "curl -X POST http://10.0.0.5:8080/admin",
    "password = \"hunter2\"",
    "libc.so.6",
    "GLIBC_2.34",
    "2.4.1",
    "error: invalid license token",
    "AES-256-CBC",
]

EHDR_SIZE = 64
PHDR_SIZE = 56
PHDR_COUNT = 3

PT_LOAD = 1
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_STRTAB = 3

SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

SHSTRTAB = b"\x00.shstrtab\x00.text\x00"
SH_NAME_SHSTRTAB = 1
SH_NAME_TEXT = 11


def build(*, packed: bool) -> bytes:
    payload = bytearray()
    payload += b"\x90" * 256                      # NOP sled
    payload += b"\x55\x48\x89\xe5\x48\x83\xec\x20"  # push rbp; mov rbp,rsp; sub rsp,0x20

    for value in STRINGS:
        payload += value.encode("utf-8") + b"\x00"

    payload += bytes(range(64)) * 4               # low-entropy filler

    if packed:
        # Deterministic pseudo-random block pushes entropy above 7.2 bits/byte.
        payload += random.Random(1337).randbytes(8192)

    payload_offset = EHDR_SIZE + PHDR_COUNT * PHDR_SIZE
    load_size = payload_offset + len(payload)
    entry = 0x400000 + payload_offset

    shstrtab_offset = load_size
    shoff = (shstrtab_offset + len(SHSTRTAB) + 7) & ~7

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8  # ELF64, little-endian, v1
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        2,            # e_type = ET_EXEC
        0x3E,         # e_machine = x86-64
        1,            # e_version
        entry,        # e_entry
        EHDR_SIZE,    # e_phoff
        shoff,        # e_shoff
        0,            # e_flags
        EHDR_SIZE,    # e_ehsize
        PHDR_SIZE,    # e_phentsize
        PHDR_COUNT,   # e_phnum
        64,           # e_shentsize
        3,            # e_shnum
        1,            # e_shstrndx
    )

    ph_load = struct.pack(
        "<IIQQQQQQ",
        PT_LOAD,
        SHF_ALLOC | SHF_EXECINSTR,  # R | X
        0,                          # p_offset
        0x400000,                   # p_vaddr
        0x400000,                   # p_paddr
        load_size,                  # p_filesz
        load_size,                  # p_memsz
        0x1000,                     # p_align
    )
    # RW without E: readelf sees GNU_STACK and reports NX on.
    ph_stack = struct.pack(
        "<IIQQQQQQ",
        PT_GNU_STACK,
        SHF_ALLOC,   # R | W, no execute
        0,
        0,
        0,
        0,
        0,
        0x10,
    )
    # GNU_RELRO without BIND_NOW: readelf reports partial RELRO.
    ph_relro = struct.pack(
        "<IIQQQQQQ",
        PT_GNU_RELRO,
        SHF_ALLOC,
        0,
        0x400000 + payload_offset,
        0x400000 + payload_offset,
        0,
        len(payload),
        0x1000,
    )

    sh_null = b"\x00" * 64
    sh_shstrtab = struct.pack(
        "<IIQQQQIIQQ",
        SH_NAME_SHSTRTAB,
        SHT_STRTAB,
        0,
        0,
        shstrtab_offset,
        len(SHSTRTAB),
        0,
        0,
        1,
        0,
    )
    sh_text = struct.pack(
        "<IIQQQQIIQQ",
        SH_NAME_TEXT,
        SHT_PROGBITS,
        SHF_ALLOC | SHF_EXECINSTR,
        0x400000 + payload_offset,
        payload_offset,
        len(payload),
        0,
        0,
        16,
        0,
    )

    blob = ehdr + ph_load + ph_stack + ph_relro + bytes(payload) + SHSTRTAB
    blob += b"\x00" * (shoff - len(blob))
    blob += sh_null + sh_shstrtab + sh_text
    return blob


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="make_dummy_elf.py",
        description="Generate a deterministic ELF64 fixture for triage.py.",
    )
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="Output path")
    parser.add_argument(
        "--packed",
        action="store_true",
        help="Append a pseudo-random block to trigger the high_entropy observation",
    )
    args = parser.parse_args(argv)

    destination = Path(args.out)
    destination.parent.mkdir(parents=True, exist_ok=True)
    data = build(packed=args.packed)
    destination.write_bytes(data)

    print(f"wrote {len(data)} bytes to {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

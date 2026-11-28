#!/usr/bin/env python3
"""scope.py — shared authorization gate for adapters that touch a target.

`exploit_test` and `nmap` both act on something outside the repository, so both
must answer the same question before they do anything:

    is this exact target covered by a written authorization?

Keeping one implementation means the two adapters cannot drift into different
interpretations of a scope file. The file format is one entry per line, with
``#`` comments:

    # exact host, wildcard, CIDR, URL prefix, or local path prefix
    127.0.0.1
    10.0.0.0/24
    api.example.test
    *.staging.example.test
    https://api.example.test/v1
    rea-workspace/eng-20261128-101500

Matching is deliberately conservative:

* a CIDR target must be fully contained in an authorized CIDR, not merely
  overlap it;
* ``*.example.com`` does not authorize ``example.com`` itself;
* a local path must resolve inside an authorized path;
* an unmatched target returns ``None`` so the caller can refuse with exit 3.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from urllib.parse import urlsplit


def load_scope(path: Path) -> list[str]:
    """Read a scope file, dropping comments and blank lines."""
    entries: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            entries.append(line)
    return entries


def host_of(target: str) -> str:
    """Extract a lower-case host from a URL, host:port, bracketed IPv6, or CIDR."""
    if "://" in target:
        return (urlsplit(target).hostname or "").lower()
    if target.startswith("[") and "]" in target:
        return target[1 : target.index("]")].lower()
    return target.split("/", 1)[0].split(":", 1)[0].lower()


def _network(value: str):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def scope_match(target: str, entries: list[str], *, is_path: bool = False) -> str | None:
    """Return the scope entry that authorizes ``target``, or ``None``."""
    if is_path:
        resolved = Path(target).expanduser().resolve()
        for entry in entries:
            try:
                resolved.relative_to(Path(entry).expanduser().resolve())
                return entry
            except (ValueError, OSError):
                continue
        return None

    # A CIDR target is a request to touch every address in it, so the whole
    # range must sit inside an authorized range. Matching only the network
    # address would let "10.0.0.5" authorize "10.0.0.5/16".
    if "/" in target and "://" not in target:
        wanted = _network(target)
        if wanted is not None:
            for entry in entries:
                allowed = _network(entry)
                if allowed is not None and wanted.subnet_of(allowed):
                    return entry
            return None

    host = host_of(target)
    if not host:
        return None

    for entry in entries:
        raw = entry.strip()
        low = raw.lower()

        if low.startswith("*."):
            suffix = low[1:]  # ".example.com"
            if host.endswith(suffix) and host != low[2:]:
                return entry
            continue

        if "://" in raw:
            if target.lower().startswith(low):
                return entry
            continue

        if "/" in raw:
            network = _network(raw)
            if network is not None:
                try:
                    if ipaddress.ip_address(host) in network:
                        return entry
                except ValueError:
                    pass
            continue

        if host == low:
            return entry

    return None


__all__ = ["host_of", "load_scope", "scope_match"]

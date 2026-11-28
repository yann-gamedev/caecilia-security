#!/usr/bin/env python3
"""nmap_wrapper.py — Phase 1 (Dissect) network surface adapter.

Purpose
-------
Give the agent a schema-stable map of a network surface instead of raw Nmap
text. The agent reads `findings` and `metrics`; it never parses Nmap output
itself, and it never invents a port or a service version.

Behaviour
---------
* Dry run by default. Nothing touches the network unless ``--execute`` is passed.
* ``--execute`` requires ``--scope``: an active scan is an authorized action,
  and the authorization is checked in code before any packet is sent.
* No shell. Arguments are passed as a list, so a target cannot inject flags.
* Full Nmap XML is written to ``rea-workspace/<target-id>/reports/nmap.raw``
  and is the only large payload.
* Exactly one envelope is written to stdout. Diagnostics go to stderr.

Exit codes
----------
0  complete             1  partial (timeout, unparsable XML)
2  invalid invocation   3  refused (bad target or out of scope)
4  nmap not installed   5  nmap failed or target unreachable

Usage
-----
    python3 tools/nmap_wrapper.py --target 127.0.0.1 --profile discovery
    python3 tools/nmap_wrapper.py --target 10.0.0.5 --profile service \\
        --scope scope/authorized.txt --execute
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

try:  # imported as a package (tools.nmap_wrapper)
    from .base import (
        DEFAULT_WORKSPACE,
        BaseSecurityTool,
        Envelope,
        Finding,
        Phase,
        Status,
        one_line,
    )
    from .scope import load_scope, scope_match
except ImportError:  # executed as a script (python3 tools/nmap_wrapper.py)
    from base import (  # type: ignore[no-redef]
        DEFAULT_WORKSPACE,
        BaseSecurityTool,
        Envelope,
        Finding,
        Phase,
        Status,
        one_line,
    )
    from scope import load_scope, scope_match  # type: ignore[no-redef]

PROFILES: dict[str, list[str]] = {
    "discovery": ["-sn"],
    "service": ["-sV", "--version-light", "-T4"],
    "full-tcp": ["-p-", "-sV", "-T4"],
}

# Hostnames, IPv4, IPv6 (bracketed or bare) and CIDR. A leading '-' or
# whitespace is rejected so the target cannot become an option.
TARGET_RE = re.compile(r"^[A-Za-z0-9._:\[\]/-]+$")

NMAP_FALLBACKS = (
    r"C:\Program Files (x86)\Nmap\nmap.exe",
    r"C:\Program Files\Nmap\nmap.exe",
    "/usr/bin/nmap",
    "/usr/local/bin/nmap",
)


def locate_nmap() -> str | None:
    found = shutil.which("nmap")
    if found:
        return found
    for candidate in NMAP_FALLBACKS:
        if Path(candidate).is_file():
            return candidate
    return None


def parse_nmap_xml(xml_path: Path) -> tuple[list[dict], list[str]]:
    """Return normalized records and informational notes.

    A host with no reported ports is still a result: discovery scans (``-sn``)
    report liveness, not services. Such a host becomes a ``host`` record
    instead of being silently dropped.
    """
    try:
        root = ET.parse(xml_path).getroot()
    except (ET.ParseError, OSError) as exc:
        return [], [f"could not parse Nmap XML: {exc}"]

    records: list[dict] = []
    notes: list[str] = []

    for host in root.findall("host"):
        addr_el = host.find("address")
        address = addr_el.get("addr") if addr_el is not None else None
        addr_type = addr_el.get("addrtype") if addr_el is not None else None

        hostnames = [
            hn.get("name")
            for hn in host.findall("./hostnames/hostname")
            if hn.get("name")
        ]

        status_el = host.find("status")
        host_state = status_el.get("state") if status_el is not None else "unknown"

        ports = host.findall("./ports/port")
        if not ports:
            records.append(
                {
                    "kind": "host",
                    "host": address,
                    "address_type": addr_type,
                    "hostnames": hostnames,
                    "state": host_state,
                    "host_state": host_state,
                    "note": "no ports reported (discovery profile, or all filtered)",
                }
            )
            continue

        for port in ports:
            state_el = port.find("state")
            service_el = port.find("service")
            records.append(
                {
                    "kind": "service",
                    "host": address,
                    "address_type": addr_type,
                    "hostnames": hostnames,
                    "host_state": host_state,
                    "protocol": port.get("protocol"),
                    "port": int(port.get("portid", "0")),
                    "state": state_el.get("state") if state_el is not None else "unknown",
                    "service": service_el.get("name") if service_el is not None else None,
                    "product": service_el.get("product") if service_el is not None else None,
                    "version": service_el.get("version") if service_el is not None else None,
                    "extra_info": service_el.get("extrainfo") if service_el is not None else None,
                    "tunnel": service_el.get("tunnel") if service_el is not None else None,
                }
            )

    if not records:
        notes.append("no hosts or services reported")
    return records, notes


def record_to_finding(record: dict, index: int, evidence_ref: str) -> Finding:
    """Map one normalized record to the five-field finding shape."""
    if record["kind"] == "host":
        detail = f"host {record['host']} {record['state']}"
        names = record.get("hostnames") or []
        if names:
            detail += f" names={','.join(names)}"
        detail += " (no ports reported)"
        confidence = 0.9 if record["state"] == "up" else 0.6
    else:
        parts = [
            f"{record['host']}:{record['port']}/{record['protocol']}",
            str(record["state"]),
        ]
        for key in ("tunnel", "service", "product", "version"):
            value = record.get(key)
            if value:
                parts.append(str(value))
        detail = " ".join(parts)
        confidence = 0.95 if record["state"] == "open" else 0.7

    return Finding(
        id=f"N-{index:03d}",
        kind=record["kind"],
        detail=one_line(detail, 700),
        confidence=confidence,
        evidence_ref=evidence_ref,
    )


class NmapTool(BaseSecurityTool):
    """Phase 1: map a network surface. Concludes nothing about weakness."""

    tool = "nmap"
    phase = Phase.DISSECT
    raw_name = "nmap.raw"

    def __init__(
        self,
        target: str,
        *,
        workspace: str | Path = DEFAULT_WORKSPACE,
        target_id: str | None = None,
        profile: str = "discovery",
        ports: str | None = None,
        extra: list[str] | None = None,
        scope: str | Path | None = None,
        timeout: int = 900,
        execute: bool = False,
    ) -> None:
        super().__init__(target_id or target, workspace=workspace)
        self.target = target
        self.profile = profile
        self.ports = ports
        self.extra = list(extra or [])
        self.scope_path = Path(scope).expanduser() if scope else None
        self.timeout = max(1, int(timeout))
        self.execute_scan = execute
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

    def _command(self, nmap_bin: str) -> list[str]:
        cmd = [nmap_bin, *PROFILES[self.profile]]
        if self.ports:
            cmd.extend(["-p", self.ports])
        cmd.extend(self.extra)
        cmd.extend(["-oX", str(self.raw_path), self.target])
        return cmd

    def run(self) -> Envelope:
        self._exit_code = 0

        if not TARGET_RE.match(self.target) or self.target.startswith("-"):
            return self._refuse(
                f"target rejected by validator: {self.target!r}",
                3,
                "pass a hostname, IP, or CIDR without leading dashes or whitespace",
            )

        if self.scope_path is not None:
            if not self.scope_path.is_file():
                return self._refuse(
                    f"scope file not found: {self.scope_path}",
                    2,
                    "create the scope file or drop --scope for a dry run",
                )
            entries = load_scope(self.scope_path)
            if not entries:
                return self._refuse(
                    f"scope file contains no entries: {self.scope_path}",
                    3,
                    "add at least one authorized target to the scope file",
                )
            if scope_match(self.target, entries) is None:
                return self._refuse(
                    f"target is not covered by {self.scope_path}: {self.target}",
                    3,
                    "add the target to the scope file only if it is authorized",
                )
        elif self.execute_scan:
            return self._refuse(
                "active scan requires --scope; nothing was sent",
                3,
                "supply --scope scope/authorized.txt to authorize this target",
            )

        nmap_bin = locate_nmap()
        if nmap_bin is None and self.execute_scan:
            return self._refuse(
                "nmap not found on PATH or in the standard install locations",
                4,
                "install Nmap 7.9x, or run without --execute for a dry run",
            )

        cmd = self._command(nmap_bin or "nmap")

        if not self.execute_scan:
            self.write_raw(
                "# nmap dry run\n"
                f"# target: {self.target}\n"
                f"# profile: {self.profile}\n"
                f"# command: {' '.join(cmd)}\n"
                "# no packets were sent\n"
            )
            return self.finalize(
                status=Status.OK,
                summary=(
                    f"Dry run: would run nmap {self.profile} against {self.target}. "
                    "No packets sent; re-run with --execute --scope <file> to scan."
                ),
                metrics={
                    "dry_run": True,
                    "profile": self.profile,
                    "timeout_s": self.timeout,
                },
                next_suggestions=[
                    f"re-run with --execute --scope <file> to scan {self.target}",
                ],
            )

        self.reports_dir.mkdir(parents=True, exist_ok=True)
        # Never adopt a stale XML file from a previous run.
        self.raw_path.unlink(missing_ok=True)

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            records, notes = (
                parse_nmap_xml(self.raw_path) if self.raw_path.exists() else ([], [])
            )
            if self.raw_path.exists():
                self.adopt_raw()
            findings = [
                record_to_finding(record, index, self.raw_ref)
                for index, record in enumerate(records, 1)
            ]
            self._exit_code = 5
            return self.finalize(
                status=Status.PARTIAL,
                summary=(
                    f"nmap {self.profile} against {self.target} exceeded "
                    f"{self.timeout}s; {len(findings)} partial records recovered."
                ),
                metrics={
                    "dry_run": False,
                    "profile": self.profile,
                    "timeout_s": self.timeout,
                    "records": len(findings),
                    "timed_out": True,
                },
                findings=findings,
                truncated=len(notes) > 0,
                next_suggestions=[
                    f"read {self.raw_ref} for the partial XML",
                    "narrow the target or raise --timeout before retrying",
                ],
            )
        except OSError as exc:
            return self._refuse(
                f"failed to launch nmap: {exc}",
                4,
                "verify the Nmap installation and that the binary is executable",
            )

        if self.raw_path.exists():
            self.adopt_raw()
        records, notes = parse_nmap_xml(self.raw_path) if self.raw_path.exists() else ([], [])

        findings = [
            record_to_finding(record, index, self.raw_ref)
            for index, record in enumerate(records, 1)
        ]

        hosts = {record["host"] for record in records if record.get("host")}
        hosts_up = len(
            {
                record["host"]
                for record in records
                if record.get("host") and record.get("host_state") == "up"
            }
        )
        services = [record for record in records if record["kind"] == "service"]
        open_ports = sum(1 for record in services if record["state"] == "open")
        filtered = sum(1 for record in services if record["state"] == "filtered")
        service_names = {
            (record["port"], record.get("service"))
            for record in services
            if record.get("service")
        }

        stderr_tail = " | ".join((proc.stderr or "").strip().splitlines()[-3:])
        failed = proc.returncode != 0

        if failed:
            self._exit_code = 5
            status = Status.ERROR
            summary = (
                f"nmap exited {proc.returncode}: {stderr_tail or 'no stderr'}. "
                f"{len(findings)} records recovered."
            )
        elif records:
            status = Status.OK
            summary = (
                f"nmap {self.profile} against {self.target}: "
                f"{hosts_up}/{len(hosts)} hosts up, {open_ports} open ports, "
                f"{len(service_names)} services ({len(records)} records). "
                f"Full XML: {self.raw_ref}."
            )
        else:
            status = Status.OK
            summary = (
                f"nmap {self.profile} against {self.target}: no hosts or services "
                f"reported. Full XML: {self.raw_ref}."
            )

        suggestions: list[str] = []
        if open_ports:
            suggestions.append(
                f"run --profile service against the responsive hosts to identify {open_ports} open ports"
            )
            suggestions.append("compare the exposed ports with the expected surface for this target")
        if not records:
            suggestions.append("confirm routing and firewall; try --extra -Pn for a host that blocks discovery")
        if notes:
            suggestions.append(f"read {self.raw_ref} for parse notes: {'; '.join(notes)[:160]}")
        if failed:
            suggestions.append("read the Nmap stderr in the raw report before retrying")

        return self.finalize(
            status=status,
            summary=summary,
            metrics={
                "dry_run": False,
                "profile": self.profile,
                "timeout_s": self.timeout,
                "hosts_total": len(hosts),
                "hosts_up": hosts_up,
                "ports_total": len(services),
                "ports_open": open_ports,
                "ports_filtered": filtered,
                "services_detected": len(service_names),
                "records": len(records),
                "exit_status": proc.returncode,
                "parse_notes": len(notes),
            },
            findings=findings,
            truncated=len(findings) > self.max_findings,
            next_suggestions=suggestions[:4],
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="nmap_wrapper.py",
        description=(
            "Phase 1 network surface adapter. Emits the normalized "
            "caecilia-security envelope; full Nmap XML goes to reports/."
        ),
    )
    parser.add_argument("--target", required=True, help="Authorized host, CIDR, or IP")
    parser.add_argument(
        "--profile",
        choices=sorted(PROFILES),
        default="discovery",
        help="Scan profile (default: discovery)",
    )
    parser.add_argument("--ports", help="Port specification, e.g. 22,80,443 or 1-1024")
    parser.add_argument(
        "--scope",
        help="Scope file with one authorized target per line; required with --execute",
    )
    parser.add_argument(
        "--workspace",
        default=str(DEFAULT_WORKSPACE),
        help="Workspace root (default: rea-workspace)",
    )
    parser.add_argument(
        "--target-id",
        help="Override the target id; defaults to the target string",
    )
    parser.add_argument("--timeout", type=int, default=900, help="Wall-clock timeout in seconds")
    parser.add_argument(
        "--extra",
        action="append",
        default=[],
        help="Extra Nmap argument; repeatable. Recorded in the raw report.",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        help="Actually run Nmap. Without this flag the adapter performs a dry run.",
    )
    args = parser.parse_args(argv)

    tool = NmapTool(
        args.target,
        workspace=args.workspace,
        target_id=args.target_id,
        profile=args.profile,
        ports=args.ports,
        extra=args.extra,
        scope=args.scope,
        timeout=args.timeout,
        execute=args.execute,
    )
    return tool.execute()


if __name__ == "__main__":
    sys.exit(main())

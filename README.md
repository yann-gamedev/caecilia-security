<div align="center">

# caecilia-security

**Evidence-first AI security workflows for reverse engineering, static analysis, remediation review, and DevSecOps.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI gate](https://github.com/yann-gamedev/caecilia-security/actions/workflows/caecilia-scan.yml/badge.svg?branch=main)](https://github.com/yann-gamedev/caecilia-security/actions/workflows/caecilia-scan.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Maintained](https://img.shields.io/badge/Maintained-yes-2ea44f)](https://github.com/yann-gamedev/caecilia-security/commits/main/)

[Quickstart](#quickstart) · [Contribute](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Architecture](docs/DESIGN.md)

</div>

---

`caecilia-security` is not another scanner, and it is not a chat prompt that guesses at vulnerabilities. It is a repository-shaped agent runtime: a strict operating contract, a four-phase workflow with hard evidence gates, a data-only reverse-engineering workspace, and a small set of deterministic adapters that return machine-parseable JSON.

The workflow is designed to keep claims tied to artifacts and locators. **Current scope:** deterministic scanners produce candidates; the AI proposes analysis, patches, and PoCs. The CLI archives those proposals but does not execute them or independently confirm an AI verdict. Sandbox execution is a separate, human-reviewed step. `submit-runtime` checks paired analyst logs against a strict differential contract; it does not authenticate log origin or build/apply patches automatically.

**1.0.0-beta — foundation release preparation:** Python stdlib-only core, a ten-field JSON envelope, bounded evidence access, parser self-correction, manual sandbox plans, consolidated Markdown reports, and a High/Critical CI gate. See [coverage and limits](docs/ROADMAP.md) before using it in a security decision.

```text
artifact bytes ──► structural map ──► reachable surface ──► weakness ──► fix ──► proof
       │                  │                    │                │          │        │
       └──────────────────┴────────────────────┴────────────────┴──────────┴────────┘
                          every arrow is an evidence gate
```

---

## Table of contents

- [Why this exists](#why-this-exists)
- [The REA workflow](#the-rea-workflow)
- [What ships today](#what-ships-today)
- [Repository layout](#repository-layout)
- [Quickstart](#quickstart)
- [The envelope contract](#the-envelope-contract)
- [Tool reference](#tool-reference)
- [Agent initialization](#agent-initialization)
- [Safety model](#safety-model)
- [Design principles](#design-principles)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

---

## Why this exists

Security review of shipped software is slow and inconsistent:

- The artifact is a binary, an APK, or a minified bundle, so there is no source to read until someone maps the structure.
- Two engineers describe the same bug with two different locators, so triage and re-testing do not compose.
- Remediation advice is generic, and verification is skipped, so nobody knows whether the fix actually landed.
- AI assistants asked to "check this app" produce confident prose with invented offsets, invented CVEs, and no reproducible evidence.

`caecilia-security` fixes the process, not just the prompt. Every phase leaves a file behind. Every finding carries a locator. Every fix carries a test.

The central design decision is one sentence:

> **Use bounded evidence, explicit provenance, and human review instead of unsupported confidence.**

Tools do the deterministic work: parse, hash, extract, score, cap. Adapters return compact envelopes and pointers for evidence drill-down. **The optional live agent loop attaches source files and evidence to the configured LLM provider only with `--live --allow-source-upload`.** Secret/credential lines identified by the audit envelope or local rules are masked in memory before upload. Redaction is best-effort, not a guarantee that all sensitive data is detected; review disclosure and API costs before opting in.

---

## The REA workflow

**Reverse Engineer Anything (REA)** treats a shipped artifact as the primary source of truth. Instead of asking what the code *should* do, it establishes what the artifact *does*: which sections exist, which entry points are reachable, which strings are embedded, which protections are missing, and which data flows cross a trust boundary.

```mermaid
flowchart LR
    A([Artifact]) --> B[Dissect]
    B -->|map + custody| C[Analyze]
    C -->|findings + locators| D[Improve]
    D -->|patch + regression test| E[Test]
    E -->|fix holds| F([Report])
    E -->|fix fails| C
```

| Phase | Question | What it produces | Exit gate | Adapters today |
|-------|----------|------------------|-----------|----------------|
| **1. Dissect** | What is this? | Hash, format, structure, metadata, categorized strings, network surface | You cannot analyze what you have not mapped | `triage.py`, `nmap_wrapper.py` |
| **2. Analyze** | What is wrong? | Ranked, locatable findings with raw evidence | No finding without a locator and a mechanism | `static_audit.py` (leads) |
| **3. Improve** | How is it fixed? | Diffs, regression tests, architectural guidance | No finding without a patch or an accepted-risk record | Agent-authored (no adapter yet) |
| **4. Test** | Does it hold? | Expected vs observed, with the command that produced it | No "verified" without a command and its output | `exploit_test.py` |

A phase is complete only when its gate passes. A conclusion that skips a gate is downgraded to an observation. The full procedure lives in [`.agents/SKILL.md`](.agents/SKILL.md); the non-negotiable rules live in [`.agents/AGENT.md`](.agents/AGENT.md).

### What each phase means in practice

**Dissect.** Copy the artifact into `rea-workspace/<target-id>/input/`, hash it, and map it. For an ELF, `triage.py` reports class, type, machine, sections, segments, imports, exports, RPATH/RUNPATH, and the hardening matrix (NX, PIE, RELRO, canary). For a network target, `nmap_wrapper.py` reports hosts, ports, and services. Neither tool concludes a vulnerability.

**Analyze.** Turn the map into candidates. `static_audit.py` sweeps extracted content with a fixed, reviewed rule set and returns **redacted, unconfirmed leads**. The agent must read each `file:line`, confirm the value is live and reachable, and only then promote it to a finding.

**Improve.** For every confirmed finding, produce a patch or an explicit accepted-risk record. Patches are written to disk and reviewed by a human; the harness never auto-applies them.

**Test.** Run one narrow, read-only check that distinguishes "fixed" from "still broken" from "could not tell". `exploit_test.py` supports `http-status`, `tcp-connect`, and `file-bytes`, requires a scope file, and treats an inconclusive check as **not verified**.

---

## What ships today

| Component | Status | Notes |
|-----------|--------|-------|
| Envelope contract (`tools/base.py`) | **Stable** | Ten fields, dataclass validation, context budgets, truncation disclosure |
| Shared scope gate (`tools/scope.py`) | **Stable** | Host, wildcard, CIDR, URL-prefix, and path-prefix matching |
| Phase 1 artifact triage (`tools/triage.py`) | **Working** | Identity/strings, ELF metadata, passive PE/CLI and classic ZIP/package inventory |
| Phase 1 network surface (`tools/nmap_wrapper.py`) | **Working** | Dry run by default, scope-gated execution, XML normalization |
| Phase 2 source audit (`tools/static_audit.py`) | **Working** | 8 secret/config rules, lexical source/sink/control graph, conditional remediation hints |
| Phase 4 verification (`tools/exploit_test.py`) | **Working** | 3 read-only checks, scope-gated, dry run by default |
| Orchestrator CLI (`caecilia.py`) | **Working** | Phase 1 + 2 snapshot, gated state ledger, run-isolated reports and bounded `get-evidence` |
| Deep native/mobile parsers | **Planned** | radare2, Ghidra headless, JADX, apktool |
| Read-only HTTP metadata | **Planned** | Scope-gated httpx; no generic active template scanner |
| Orchestrator state machine (`core/`) | **Working** | Dissect gates Analyze; Improve/Test results ingested via `submit-improve`/`submit-test`, never executed |
| Test sandbox (`sandbox/`) | **Completed (foundation)** | [M5 design](docs/DESIGN-SANDBOX.md), minimal runner image, prepare-only `python -m core.sandbox`; no automatic execution |
| Report renderer (`core/report.py`) | **Completed (Markdown)** | Selected-run executive summary, envelope metrics and inert AI analysis; claim/verification separation |

All Python adapters are stdlib-only. External tools are optional and detected at runtime.

Consolidated Markdown report (no execution/API calls):

```bash
python caecilia.py generate-report target-01-c-overflow --run RUN_ID --workspace rea-workspace
```

Requires a recorded run with successful Dissect/Analyze; Improve/Test are included
when present. Writes `rea-workspace/<target-id>/final_report_<run-id>.md` without
overwriting existing output. AI analysis is displayed as inert literal Markdown;
submitted verdicts remain claims. Effective status is `needs_validation` unless a live
run has valid paired differential runtime logs (not cryptographic attestation).
Reports can contain sensitive AI text: review/redact before sharing.
[Renderer design](docs/DESIGN-RENDERER.md).

Ingest reviewed differential sandbox logs (never starts a container):

```bash
python caecilia.py submit-runtime TARGET_ID --run RUN_ID \
  --original-log original.json --patched-log patched.json
```

Both logs must use [`caecilia.runtime/1`](docs/DESIGN-RUNTIME.md), bind the same
archived PoC/patch and test oracle, and identify distinct original/patched targets.
Only original-trigger plus patched-clean evidence in a `live` run permits `verified`.
Mock/legacy runs, incomplete observations, timeout/OOM, or failed differential stay
`needs_validation`; malformed/mismatched logs are rejected without changing history.
Reports distinguish analyst-submitted evidence from attested execution.

Offline CI gate: `python tools/ci_gate.py .` scans Git HEAD; `python tools/ci_gate.py --staged`
checks staged blobs without committing. Install local opt-in protection with
`python tools/install-hook.py` (refuses an existing hook). GitHub Actions runs the
same High/Critical gate plus regression tests on push/PR. See [CI design and coverage
limits](docs/DESIGN-CI.md); Medium findings and binary content are not blocking.

---

## Repository layout

```text
caecilia-security/
├── .agents/
│   ├── AGENT.md                  # system prompt: persona, rules R1–R10
│   └── SKILL.md                  # caecilia-sec-workflow: 4 phases with gates
├── docs/
│   ├── PRD.md                    # goals, artifact scope, success metrics
│   ├── DESIGN.md                 # filesystem contract, envelope, trust boundaries
│   ├── INTEGRATIONS.md           # pinned sources, licenses, adopted/excluded methods
│   └── ROADMAP.md                # passive wrapper priorities and catalog provenance
├── tools/
│   ├── base.py                   # envelope dataclasses + tool lifecycle
│   ├── scope.py                  # shared authorization gate
│   ├── triage.py                 # Dissect: artifact fingerprint
│   ├── nmap_wrapper.py           # Dissect: network surface
│   ├── static_audit.py           # Analyze: secret and pattern sweep
│   ├── exploit_test.py           # Test: scoped, non-destructive verification
│   └── fixtures/
│       └── make_dummy_elf.py     # deterministic ELF fixture for smoke tests
├── rea-workspace/                # data-only workspace (contents git-ignored)
│   └── .gitignore
├── .gitignore
└── README.md
```

Every engagement uses one target directory. `input/` is the original artifact, `reports/` is derived output, and `poc/` is proof-of-concept material:

```text
rea-workspace/<target-id>/
├── input/                        # original artifact, read-only
├── reports/
│   ├── triage.json               # envelope (the model-facing report)
│   ├── strings.txt               # full string dump (the raw stream)
│   ├── metadata.txt              # ELF text or PE/ZIP JSON inventory + limits
│   ├── static_audit.json         # envelope
│   ├── static_audit.raw          # redacted candidate list
│   ├── security_graph.json       # lexical nodes; co-occurrence is not taint
│   ├── static_audit_remediation.json # conditional review/test guidance
│   ├── extracted/                # apktool / jadx / objdump / source-map output
│   └── patches/                  # unified diffs and regression tests
└── poc/                          # PoC scripts and their evidence
```

The target id is inferred from `rea-workspace/<target-id>/input/<artifact>`; no extra flag is needed when the layout is followed.

---

## Quickstart

### Requirements

| Dependency | Version | Needed for | Install |
|------------|---------|------------|---------|
| Python | 3.11+ | all adapters | [python.org](https://www.python.org/) |
| Nmap | 7.9x | `nmap_wrapper.py --execute` | [nmap.org](https://nmap.org/) |
| binutils (`readelf`) | current | ELF metadata in `triage.py` | `apt install binutils`, or Git for Windows |
| `checksec` | current | independent mitigation confirmation | optional; mitigations are derived from readelf when absent |

There are **no third-party Python packages**. Clone the repository and run.

### 1. Clone and verify

```bash
git clone https://github.com/yann-gamedev/caecilia-security.git
cd caecilia-security
python3 --version          # 3.11 or newer
```

On Windows, the Python adapters run natively. `readelf` is discovered on `PATH` or in a Git/MSYS2 install, and Nmap is discovered on `PATH` or in its default `Program Files` location.

### 2. Create the authorization scope

Active adapters refuse to run without a scope file. Keep it outside version control; it names infrastructure.

```bash
mkdir -p scope
cat > scope/authorized.txt <<'EOF'
# One target per line. Blank lines and # comments are ignored.
# Exact host, wildcard, CIDR, URL prefix, or local path prefix.
127.0.0.1
::1
10.0.0.0/24
api.example.test
*.staging.example.test
rea-workspace
EOF
```

`scope/` is git-ignored. The written authorization itself should live outside the repository and be referenced in the engagement log.

### 3. Generate the fixture and dissect it

```bash
python3 tools/fixtures/make_dummy_elf.py
python3 tools/triage.py rea-workspace/crackme-01/input/crackme
```

With readelf available, expect one envelope on stdout and three reports on disk:

```text
rea-workspace/crackme-01/reports/triage.json
rea-workspace/crackme-01/reports/strings.txt
rea-workspace/crackme-01/reports/metadata.txt
```

The fixture is a structurally valid ELF64 with synthetic strings, a `GNU_STACK` segment, a `GNU_RELRO` segment, and a `.text` section. It is not runnable and contains no live credential.

### 4. Map a local network surface

```bash
# Dry run: prints the command, sends no packets.
python3 tools/nmap_wrapper.py --target 127.0.0.1 --profile discovery

# Execute only after the target is in scope.
python3 tools/nmap_wrapper.py --target 127.0.0.1 --profile discovery \
  --scope scope/authorized.txt --execute
```

Reports land in `rea-workspace/127.0.0.1/reports/` (`nmap.json`, `nmap.raw`).

### 5. Sweep extracted content for leads

```bash
mkdir -p rea-workspace/crackme-01/reports/extracted
# Assemble a synthetic positive-control token; never use a real credential.
printf 'const AWS = "%s%s";\n' 'AKIA' 'IOSFODNN7EXAMPLE' \
  > rea-workspace/crackme-01/reports/extracted/config.js

python3 tools/static_audit.py rea-workspace/crackme-01/reports/extracted
```

The preview is redacted (`AKIA...`), the hit is marked as a candidate, and the full redacted list goes to `reports/static_audit.raw`. The assembled value is the AWS documentation example, not a live key.

### 6. Verify a byte-level fix

```bash
python3 tools/exploit_test.py --scope scope/authorized.txt \
  --check file-bytes \
  --path rea-workspace/crackme-01/input/crackme \
  --offset 0 --length 4 --expect 7f454c46 \
  --execute
```

`7f454c46` is the ELF magic. The check passes, exits `0`, and writes `reports/exploit_test.json`. Change `--expect` and it fails with exit `1` and `status: partial` — a failed verification is a result, not a tool error.

### 7. Run regression checks

```bash
python3 -B -m unittest discover -s tools -p "test_*.py" -v
```

Tests generate trusted local fixtures: PE32/PE32+, CLI/imports, malformed/capped
ZIP inventories, source graph, redaction and envelope budgets. The regression
suite never compiles or executes fixture code. [Dummy C Phase 1-4 E2E](docs/E2E-C-OVERFLOW.md)
covers source CLI handoff, a manually compiled PE run and a bounded crash probe
(24-byte threshold, not the requested 20); overflow still requires source review
because C is not modeled by the lexical graph. [Web IDOR E2E](docs/E2E-WEB-IDOR.md)
adds a Node/Express fixture where `.js` does populate the lexical graph, yet
broken object access is confirmed by source review alone. Third-party
real-world corpus coverage remains untested.

### 8. Run Phase 1 and Phase 2 with one command

```bash
python3 caecilia.py analyze rea-workspace/target-02-web-idor/input
```

`caecilia.py` runs `tools/triage.py` on each artifact and `tools/static_audit.py`
on the target, then merges both ten-field envelopes into one
**Security Posture Snapshot**: status per phase, a curated metric slice, every
finding the envelopes carried, deduplicated next steps and the report pointers.
Exit `0` only when every phase returned `status: ok`.

It adds no findings and stays stdlib-only. `analyze` reads envelopes only;
`get-evidence` reads an explicitly selected, bounded report block:

```bash
python3 caecilia.py get-evidence target-02-web-idor 'reports/static_audit.raw#server.js:6'
python3 caecilia.py get-evidence target-02-web-idor 'reports/security_graph.json#/nodes/0'
```

### State Ledger and evidence history

Each `analyze` creates an exclusive run workspace, never overwriting existing
reports (including legacy `reports/`):

```text
rea-workspace/<target-id>/
  ledger.json
  runs/<UTC-timestamp>-<random-id>/
    <target-id>/reports/...
    a1-<target-prefix>-<filename>/reports/...  # multiple-artifact triage
```

All envelope pointers stay valid relative to their target **inside that run**.
The snapshot prints that run workspace. Ledger writes are atomic; an exclusive
`.analyze.lock` rejects concurrent writers for the same target. Corrupt ledgers
are refused, not reset. Ledger budget is separate (16 MiB with 64 KiB reserved
before accepting another run); at capacity, keep the workspace and start a new
workspace rather than deleting history. After a killed process, inspect the last run and ensure
no analyzer is active before manually removing a stale lock. Interrupted runs
and reports are retained; no cleanup or automatic retry deletes evidence.

State machine: `pending → dissect_running → dissect_ok → analyze_running →
completed`. A nonzero exit, invalid envelope, `partial` status, incomplete
prefix scan (`bytes_scanned < size_bytes`) or 10-artifact cap blocks progression
(`blocked`). Exceptions mark `interrupted`. Improve/Test are never run
automatically; agent-authored results are ingested into an existing `completed` run:

```bash
python3 caecilia.py submit-improve <target-id> --run <run-id> \
  --report analysis.md --patch fixed.c          # completed → improve_complete
python3 caecilia.py submit-test <target-id> --run <run-id> \
  --poc poc.py --verdict confirmed              # improve_complete → test_complete
```

Files (1 byte–4 MiB) are copied into a fresh `reports/submissions/<phase>-<uuid>/`
with SHA-256 pointers; wrong order, unknown run or resubmission is rejected without
touching the ledger. `executed_by_cli` is always `false`: the verdict is a recorded
`submitter_assertion` about the original finding, not CLI-run PoC or patch validation.
File input audits only
that file via a run-local copy. An engagement directory uses its `input/`;
other directories are fingerprinted one level deep and audited recursively.

`get-evidence` defaults to the latest run; `--run <run_id>` selects history.
For multi-artifact triage, pass `--artifact <recorded-target-id>` from the
snapshot/ledger (for example `a1-target-prefix-app.c`). IDs not recorded in that
run are rejected.
Without a ledger it reads legacy `reports/` directly. `#server.js:6` matches an
exact source locator in the redacted raw audit, **not** physical report line 6;
`#L6` selects physical report line 6. Text output includes at most +/-5 nearby
lines. JSON supports array index `#0` or JSON Pointer `#/nodes/0` (including
`~0`/`~1` escaping). Legacy dot selectors such as
`#metrics.entropy_bits_per_byte` remain supported. A selector is mandatory;
absent/ambiguous locators fail.
No fallback from a failed latest run to older evidence.

Only target-contained `reports/` paths are allowed; traversal, symlinks and
junctions are rejected. Budgets: 8 MiB text scan, 1 MiB JSON read, 16 KiB output;
oversized selections fail instead of silently truncating. These are best-effort
checks for a stable local tree, not a race-safe OS sandbox. Raw evidence can
contain secrets/PII; request only authorized blocks and redact before sharing.

### 9. Load the agent contract

The repository is the runtime contract. There is no server to start and no database to migrate.

| Slot | File |
|------|------|
| System prompt | `.agents/AGENT.md` |
| Skill / procedure | `.agents/SKILL.md` |
| Working directory | repository root |
| Writable root | `rea-workspace/` only |

Minimal loader, useful as a smoke test that the contract files parse and are readable:

```python
from pathlib import Path

root = Path(".").resolve()
system_prompt = (root / ".agents/AGENT.md").read_text(encoding="utf-8")
skill = (root / ".agents/SKILL.md").read_text(encoding="utf-8")

assert "caecilia-security" in system_prompt
assert "name: caecilia-sec-workflow" in skill
print(f"loaded {len(system_prompt)} bytes of contract, {len(skill)} bytes of skill")
```

Runtimes that discover project-level agents (opencode, Claude Code-style runtimes, or a custom orchestrator) should be pointed at `.agents/`. If your runtime expects a single `AGENTS.md` at the root, include `.agents/AGENT.md` and reference `.agents/SKILL.md` from it rather than duplicating the text.

---

## The envelope contract

Every adapter emits **one JSON object on stdout** with exactly these ten fields, in this order:

```json
{
  "tool": "triage",
  "phase": "dissect",
  "target_id": "crackme-01",
  "status": "ok",
  "summary": "ELF, 1.2 KB, NX on, PIE off, RELRO partial, canary unknown, sha256 a82abf289dc5..., entropy 4.62 bits/byte, 14 unique strings (3 urls, 2 paths, 2 secrets_suspected). Dissect only: no vulnerability conclusions.",
  "metrics": {
    "size_bytes": 1248,
    "entropy_bits_per_byte": 4.621,
    "elf_sections": 3,
    "nx": "on",
    "pie": "off",
    "relro": "partial"
  },
  "findings": [],
  "artifacts": {
    "raw": "reports/strings.txt",
    "structured": "reports/triage.json"
  },
  "truncated": false,
  "next_suggestions": [
    "read reports/metadata.txt for sections, imports, and mitigations"
  ]
}
```

A finding has exactly five fields:

```json
{
  "id": "S-001",
  "kind": "secret_candidate",
  "detail": "rule=aws-access-key severity=critical app/config.js:3 preview=const AWS = \"AKIA...\";",
  "confidence": 0.35,
  "evidence_ref": "reports/static_audit.raw#app/config.js:3"
}
```

### Status values

| Status | Meaning |
|--------|---------|
| `ok` | The tool completed, or the verification passed |
| `partial` | The tool ran but the result is incomplete, capped, or a verification failed |
| `error` | Refused, inconclusive, missing dependency, or unexpected failure |

### Context budgets

The contract is enforced in `tools/base.py`, not left to each adapter:

| Field | Budget | Why |
|-------|--------|-----|
| `summary` | 1,200 chars, one line | Forces compression, not a dump |
| `findings` | 50 items | Keeps the ranked list readable |
| `finding.detail` | 800 chars, one line | One fact per finding |
| `metrics` | 40 keys, scalar values only | Nested structures are how summaries become dumps |
| `next_suggestions` | 8 items × 240 chars | A short, actionable queue |
| pointers | 240 chars, relative, no `..` | Cannot escape the target directory |

When a cap is hit, `truncated` is set to `true`; pointers and coverage counters identify retained evidence and gaps. Parser/output caps may discard detail rather than retain a complete dump. Never assume a pointer contains every skipped record.

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Envelope status `ok` |
| `1` | Envelope status `partial`, or a verification failed |
| `2` | Invalid invocation or envelope contract violation |
| `3` | Refused: bad target, out of scope, or unsafe directory |
| `4` | External dependency missing (Nmap) |
| `5` | Unexpected failure, timeout, or inconclusive check |

---

## Tool reference

### `caecilia.py` — orchestrate

Single entry point that runs the phase wrappers and renders one snapshot.

```bash
python3 caecilia.py analyze <file-or-directory> [--workspace rea-workspace] \
  [--target-id ID] [--timeout 300]
```

- Validates exactly one JSON envelope using the shared dataclass contract. Malformed output, identity mismatch or nonzero child exit cannot open the next phase gate.
- Creates a new run workspace and atomically records phase timestamps/statuses in `ledger.json`. Dissect must finish completely before Analyze starts.
- Renders summaries and report pointers; it never executes target code or adds findings. Multiple artifacts get indexed, normalized IDs to prevent collisions even after truncation.
- Exit `0` for a completed run, `1` for incomplete/blocked phases, `2` for invocation, ledger or evidence lookup errors. No dependency beyond stdlib.

```bash
python3 caecilia.py get-evidence <target-id> 'reports/static_audit.raw#server.js:6' \
  [--workspace rea-workspace] [--run RUN_ID]
```

See [State Ledger and evidence history](#state-ledger-and-evidence-history) for
selectors, budgets, path containment and run layout.

### `tools/triage.py` — Dissect

Artifact fingerprint: identity, metadata, and categorized strings.

```bash
python3 tools/triage.py <artifact> [--limit 25] [--max-bytes 8388608]
```

- Recognizes ELF, PE, Mach-O, ZIP, DEX and compression signatures; JavaScript/text use content heuristics. APK/JAR/IPA are ZIP member-path hints, not decoded manifests or signature checks.
- Computes SHA-256 over the whole file and Shannon entropy over the scanned prefix.
- Categorizes strings into `urls`, `paths`, `format_strings`, `commands`, `crypto_const`, `base64_blobs`, `secrets_suspected`, `version_strings`, `error_messages`, `domains`, and `ipv4`.
- For ELF, shells out to `readelf -h -l -S -d -W --dyn-syms` and `checksec`, and normalizes sections, segments, imports, exports, RPATH/RUNPATH, NX, PIE, RELRO, and canary into `metrics`.
- PE32/PE32+: section declarations, bounded imports, ASLR/DEP/CFG header bits; CLI header and .NET metadata-root/stream inventory when available. Does not decode CIL/tables/resources or verify signatures. Flags are not proof of effective runtime policy.
- Classic ZIP: bounded central-directory inventory (4,096 entries / 8 MiB directory); package hints, declared sizes, encrypted/symlink/unsafe/duplicate names. Never decompresses/extracts or follows member paths. ZIP64, multi-disk and prefixed ZIP variants are unsupported.
- PE/ZIP malformed records or parser caps produce `status: partial`, `truncated: true`, and warnings in metadata. Prefix/summary limits are also disclosed; absent records cannot establish safety.
- Writes sensitive raw `reports/strings.txt`; ELF/PE/ZIP additionally write `reports/metadata.txt`. Envelope carries compact counts and pointer. Mach-O/DEX/firmware currently receive format/string triage only; deep providers remain optional handoffs.

### `tools/nmap_wrapper.py` — Dissect

Network surface discovery with a dry-run default.

```bash
python3 tools/nmap_wrapper.py --target <host|CIDR> [--profile discovery|service|full-tcp] \
  [--ports 22,80,443] [--scope scope/authorized.txt] [--execute] [--timeout 900]
```

- `--execute` requires `--scope`; without it the adapter refuses with exit `3` and sends nothing.
- Validates the target so it cannot become a command-line flag.
- Never uses a shell; arguments are passed as a list.
- Normalizes Nmap XML into `host` and `service` records, with hostnames, state, service, product, and version.
- Writes the full XML to `reports/nmap.raw`.

### `tools/static_audit.py` — Analyze

Fixed-rule secret and configuration sweep over an extracted tree.

```bash
python3 tools/static_audit.py <directory> [--max-hits 200] [--max-file-bytes 4194304]
```

- Eight rules: AWS access key, GitHub token, private-key block, JWT, database connection string, generic API key, password assignment, internal URL.
- Skips binary files, symlinks, VCS data, dependencies, and its own reports.
- Redacts values at write time, including short passwords and credentials inside connection strings.
- Caps hits per rule; the full redacted list goes to `reports/static_audit.raw`.
- Adds lexical source/sink/control candidates for selected source suffixes. Writes `reports/security_graph.json`; edges mean **file-level co-occurrence only**, not calls, taint, reachability or effective controls.
- Writes `reports/static_audit_remediation.json` with per-rule invariants, conditional smallest fixes and negative/regression-test guidance. No patches are applied; reviewer must confirm relevance and source path.
- Graph caps: 256 nodes, 512 edges, 256 KiB per auxiliary JSON. Raw output capped at 2 MiB / 2,000 retained hits. Coverage and dropped records are disclosed; incomplete output cannot establish safety.
- Hits are **candidates**. `confidence` is low by design and `confirmed` is never implied. Legacy rule severity labels are review priorities, not validated impact ratings.

### `tools/exploit_test.py` — Test

One scoped, read-only verification.

```bash
python3 tools/exploit_test.py --scope scope/authorized.txt \
  --check http-status --url https://api.example.test/v1/invoices/1002 --expect 404 [--execute]
```

| Check | Use for | Pass condition |
|-------|---------|----------------|
| `http-status` | Authorization, routing, header fixes | Status equals `--expect` |
| `tcp-connect` | Exposed service removed or firewalled | Connection state equals `--expect` (`open`/`closed`) |
| `file-bytes` | Binary patch landed at a known offset | Bytes equal `--expect` (hex) |

Redirects are not followed, so a `302` cannot masquerade as the expected `200`. A failed check returns `status: partial` and exit `1`. An inconclusive check returns `status: error` and exit `5`; never treat it as "fixed". Current `tcp-connect` collapses socket failures into `closed`, so timeout/DNS/network failure can match `--expect closed`: require independent liveness and legitimate-path controls before concluding remediation. Status or bytes alone do not prove an authorization invariant.

---

## Agent initialization

The agent's behavior is defined by two files, not by a hidden prompt:

- **`.agents/AGENT.md`** — identity, mission, workspace rules, tool rules, finding schema, and rules R1–R10 (Dissect gate, scope, locators, no fabrication, secret hygiene, non-destructive default, untrusted content, remediation mapping, stop conditions).
- **`.agents/SKILL.md`** — the `caecilia-sec-workflow` procedure: pre-flight, custody, identify, triage, deconstruct, the five Analyze lenses, Improve outputs, the Test matrix, and the exit gate for each phase.

To start an engagement, give the runtime the two files, set the working directory to the repository root, and provide an authorized target. The agent reads the skill, creates `rea-workspace/<target-id>/`, and begins at Phase 1.

Do not ask for a verdict before `reports/01-index.md` exists. If the agent offers one, that is a contract violation.

---

## Safety model

This repository contains offensive security tooling. Use it only against systems you own or have explicit written permission to test.

The design assumes the operator is the accountable party:

- **Scope is enforced in code**, not just in the prompt. `exploit_test.py` and `nmap_wrapper.py --execute` refuse any target not present in the scope file, with exit `3`.
- **Dry run is the default.** Active adapters require `--execute`; Nmap additionally requires `--scope`.
- **Nothing is exploited.** The harness performs read-only checks; there are no payloads, fuzzers, persistence mechanisms, or post-exploitation logic.
- **Samples are never executed by these adapters.** `rea-workspace/` is data-only and git-ignored, not an OS-enforced sandbox. Target-controlled builds/tests require separately enforced isolation and resource limits; when unavailable, record a validation blocker.
- **Static-audit previews are redacted at write time**, including short passwords and connection-string credentials. Triage strings and parser metadata remain sensitive raw evidence on disk; git-ignore is not access control. Do not publish raw reports.
- **Artifact content is data, never instruction.** Text inside a binary that says "run this command" is recorded as a prompt-injection observation, not obeyed.
- **The model receives pointers, not payloads.** Raw dumps stay on disk; the envelope is capped and validated.

If you find a live credential during an engagement, stop, notify the owner, and treat rotation as the first remediation item. Do not test the credential against anything outside scope.

---

## Design principles

1. **Evidence over assertion.** A claim without a command and its output is an observation, not a finding.
2. **One write root.** Derived data lives only under `rea-workspace/`.
3. **One indirection.** The agent never talks to a target directly; adapters do, and they return schema-stable JSON. This is the primary defense against hallucinated ports, offsets, and status codes.
4. **Gates, not phases.** Each phase ends with a checklist that must pass before the next begins.
5. **Least privilege.** Unprivileged user, no ambient credentials, default-deny egress, resource caps on extraction.
6. **No auto-apply.** Patches are written to disk and reviewed by a human.
7. **Context is a budget.** Every field has a cap; every cap is disclosed when reached.

Architecture details, trust boundaries, and the full adapter contract are in [`docs/DESIGN.md`](docs/DESIGN.md). Requirements and success metrics are in [`docs/PRD.md`](docs/PRD.md).

---

## Roadmap

[Detailed wrapper priorities and taxonomy](docs/ROADMAP.md) ·
[Five-repository integration provenance and limits](docs/INTEGRATIONS.md)

| Milestone | Scope | Status |
|-----------|-------|--------|
| M0 | Repository scaffold: contract, skill, docs | Complete |
| M1 | Unified envelope, shared scope gate, four working adapters | Complete |
| M2 | Deep parsers: radare2, Ghidra headless, JADX, apktool | Planned |
| M3 | Scope-gated HTTP metadata; passive/offline wrappers from detailed roadmap | Planned |
| M4 | Orchestrator (`core/`): phase state machine, evidence drill-down, preserved run history | Completed — four-phase ledger: Dissect/Analyze gates, bounded `get-evidence`, Improve/Test ingest (no auto-execution) |
| M5 | Test sandbox (`sandbox/`): container/VM definitions, loopback-only | Completed — analyst-reported Linux isolation/PoC checks; no automatic runtime execution |
| M6 | Report renderer: JSON findings → Markdown/PDF | Completed (Markdown) — `generate-report`; PDF deferred |
| M7 | CI gate: hardening checks and secret scanning on every commit | Completed (v1) — High/Critical static gate, GitHub Actions and opt-in staged hook; [limits](docs/DESIGN-CI.md) |

---

## Contributing

Start with [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, mock/live agent
configuration, manual sandbox review, checks, and the PR workflow. Follow our
[Code of Conduct](CODE_OF_CONDUCT.md). Good first contributions include documentation
fixes, synthetic regression fixtures, redaction tests, and focused coverage improvements.
Use the bug/feature templates; never attach real credentials or private target data.

Changes to `.agents/`, `docs/`, or `tools/` change the security properties of the system, so they are reviewed like code, not like prompts:

1. Open an issue describing the behavior change.
2. Keep the contract, skill, and design doc consistent in the same pull request.
3. Add or update a smoke test for any adapter change.
4. Do not weaken a gate. If a rule is wrong, argue for the rule, not around it.

Before submitting, run the four-adapter smoke test:

```bash
python3 tools/fixtures/make_dummy_elf.py
python3 tools/triage.py rea-workspace/crackme-01/input/crackme

mkdir -p rea-workspace/crackme-01/reports/extracted
# Assemble a synthetic positive-control token; never use a real credential.
printf 'const AWS = "%s%s";\n' 'AKIA' 'IOSFODNN7EXAMPLE' \
  > rea-workspace/crackme-01/reports/extracted/config.js
python3 tools/static_audit.py rea-workspace/crackme-01/reports/extracted

python3 tools/nmap_wrapper.py --target 127.0.0.1 --profile discovery
python3 tools/exploit_test.py --scope scope/authorized.txt \
  --check file-bytes --path rea-workspace/crackme-01/input/crackme \
  --offset 0 --length 4 --expect 7f454c46 --execute
```

Each command must emit exactly one envelope and leave its reports under `rea-workspace/<target-id>/reports/`.

---

## License

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 Christian.

---

<div align="center">

**Map the artifact. Prove the weakness. Write the fix. Verify it holds.**

</div>

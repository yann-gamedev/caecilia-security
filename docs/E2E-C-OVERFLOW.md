# E2E Phase 1–3: compiled dummy C fixture

Run: 2026-11-28, Windows, GCC MSYS2 15.2.0. Authorized local synthetic target:
`rea-workspace/target-01-c-overflow/`. Not a third-party real-world corpus test.

## Reproduce

Use an already-installed trusted compiler; do not run the resulting executable.
The reviewed source deliberately contains unsafe code and a **dummy** password.
Never deploy it. Workspace contents remain git-ignored.

```powershell
New-Item -ItemType Directory -Force rea-workspace/target-01-c-overflow/input
Copy-Item tools/fixtures/vuln_app.c rea-workspace/target-01-c-overflow/input/vuln_app.c
# Optional build; Windows GCC emits PE, not ELF. Do not execute binary.
gcc -O0 -fno-stack-protector rea-workspace/target-01-c-overflow/input/vuln_app.c -o rea-workspace/target-01-c-overflow/input/vuln_app.exe
python3 -B tools/triage.py rea-workspace/target-01-c-overflow/input/vuln_app.exe --target-id target-01-c-overflow
python3 -B tools/static_audit.py rea-workspace/target-01-c-overflow/input --target-id target-01-c-overflow
```

If compiler unavailable, triage `vuln_app.c` instead. Do not install a compiler or
change global security policy for this test. Build command deliberately disables
stack protector only; it does not turn off every platform mitigation. Compile
only this reviewed fixture, not arbitrary target build hooks.

## Phase 1 — observed handoff

| Observation | Result |
|---|---|
| Source SHA-256 | `f6f8652c24fd27ff4a7cc790f7702168a34d53f8dcb9ebed13e70229e7b2e7c3` |
| Binary SHA-256, this build only | `3934c28b32702330c7965fa5fa04a5cbb6840c1e3c96027b4a305e5c8bf37662` |
| Build | Exit 0; executable never run |
| Triage | Exit 0, `ok`, 10 fields, 30 scalar metrics, `truncated=false` |
| Binary metadata | PE32+, x86-64 `0x8664`, 133121 bytes, 19 sections, 9 DLLs / 43 import symbols |
| Mitigation declarations | ASLR/DEP true, CFG false; no runtime effectiveness claim |
| Imports | `strcpy`, `strcmp`; not proof of vulnerable call paths by themselves |
| Static audit | Exit 0, `ok`, 10 fields, 31 scalar metrics; 1 source scanned, 1 binary skipped |
| Secret candidate | 1 `password-assignment` at `vuln_app.c:5`; preview redacted |
| Source graph | 0 nodes / 0 edges: C/argv/strcpy not modeled |

Binary hashes/sizes can vary with toolchain, timestamps and build directory.
Raw `strings.txt`, `metadata.txt`, `static_audit.raw` and both envelopes stay
local. Triage raw strings may contain dummy credential; not committed. Full
local analysis: `rea-workspace/target-01-c-overflow/reports/analysis.md`.

## Phase 2 — reviewed findings

- **CWE-121:** `vuln_app.c:9,15` copies caller-controlled `argv[1]` with `strcpy`
  into `char name[16]`. No length guard. Up to 15 bytes plus NUL fits; 16 input
  bytes require 17 output bytes. Password comparison at line 17 happens later.
  Source-confirmed defect, independently reviewed; runtime crash, auth bypass,
  code execution and binary/source instruction correspondence remain untested.
- **CWE-798:** `vuln_app.c:5,17` embeds and uses global dummy password in `strcmp`.
  Scanner detected a candidate; source review established use. Dummy literal
  also observed at binary file offset `0x2200`; not a real credential incident.

No deployment severity assigned. Rule's `medium` label is review priority, not
confirmed impact. Scanner did **not** detect overflow automatically: `.c` absent
from lexical source suffixes and there is no C `argv`/`strcpy` model. Empty graph
and `strings_secrets_suspected=0` must not be read as safety guarantees.

## Phase 3 — proposed remediation

Keep argument-count guard before `argv` access. Enforce buffer invariant:

```c
size_t name_len = strlen(argv[1]);
if (name_len >= sizeof name) {
    fputs("name too long\n", stderr);
    return 2;
}
memcpy(name, argv[1], name_len + 1);
```

Remove global literal. For this dummy only, inject `VULN_APP_ADMIN_PASSWORD` and
reject unset/empty values; no default fallback. Production needs approved secret
storage/OS identity and authentication-specific hashing/KDF, not a shared
plaintext password. Replace password argv with approved non-echo input; argv is
visible to process tooling. Print no secret. Move name output after auth.

Proposed full source stays in local `reports/patches/vuln_app.fixed.c`; original
input unchanged. Compatibility changes: names above 15 bytes now rejected,
missing secret fails closed. Re-enable stack protection in production builds;
mitigations never replace bounds checks.

## Phase 4 — safe crash PoC (run 2026-11-28)

`tools/fixtures/crash_test.py` (mirrored to the engagement workspace as
`poc/crash_test.py`) runs the **self-authored** executable with `subprocess.run`,
sends `"A" * n` as `argv[1]`, and records the process result. No shellcode, no
debugger attach, no gadget search, no network or persistence interaction.

```powershell
python3 -B rea-workspace/target-01-c-overflow/poc/crash_test.py `
  rea-workspace/target-01-c-overflow/input/vuln_app.exe `
  --out rea-workspace/target-01-c-overflow/reports/poc_result.json
```

| Input bytes | Exit code | Verdict |
|---|---|---|
| 8, 15, 16 | `0x00000001` | exited |
| **20 (requested headline case)** | **`0x00000001`** | **exited, no fault** |
| 24, 32, 64 | `0xC0000005` | access_violation |

**The 20-byte premise did not hold on this build.** Twenty bytes is past the
16-byte buffer boundary but does not reach the saved return address in this
stack layout; the first fatal fault appears at **24 bytes**. The result file
therefore keeps `primary_case` (20 bytes) unedited next to the measured ladder,
reports `first_crashing_input_bytes: 24`, and marks CWE-121 `confirmed` on the
basis `out_of_bounds_write_reached_a_fault` — not on a crash at the requested
size.

The out-of-bounds write itself is deterministic in C semantics (16 input bytes
require 17 output bytes including NUL); *when* that becomes a fault depends on
stack layout, optimization and CRT. The 20-vs-24 difference is a build artifact,
not a difference in the defect. `artifact_sha256_before == artifact_sha256_after`
confirms the binary was not modified by the test.

Not proven, not claimed: control-flow hijack, code execution, authentication
bypass via the overflow. Remediation runtime behavior is still unverified; the
next-phase sandbox plan above remains outstanding.

## Regression check and scope

```powershell
python3 -B -m unittest tools.test_e2e_workflow -v
python3 -B -m unittest discover -s tools -p "test_*.py" -v
```

Regression copies trusted fixture into temporary workspace, invokes both CLI
adapters on source, verifies hashes, ten-field envelopes, at most 40 scalar
metrics, persisted reports, secret redaction, remediation handoff, unchanged
input and explicit C graph gap. The regression suite itself never compiles or
executes target code; the Phase 4 crash run above is a separate, manual,
operator-requested step against the self-authored fixture only.
Manual run additionally exercised compiled PE triage. Focused E2E check passed;
full stdlib suite passed all tests. Manual analysis is not an automated
causal-analysis engine; generated file is not proof of patch efficacy.

# M5 — Test sandbox foundation

Status: **Completed (foundation)**. Analyst reported Linux runtime validation on
2026-11-28: fork-bomb containment and isolated buffer-overflow PoC execution passed.
Raw runtime logs were not provided/ingested; this is analyst-reported validation,
not a new ledger attestation. No CLI or agent-loop path executes a container, PoC,
patch, target binary or target build. Docker/Podman is not installed on the development
host; local runtime checks remain unavailable.
M4 `test_complete` continues to mean artifacts ingested, not exploit confirmed.

## 1. Trust boundary and flow

1. LLM output stays untrusted. `submit-test` archives `poc.py` with SHA-256.
2. An analyst selects a dedicated `input/` (or run-local `audit-input/`) fixture,
   reviews it and the archived PoC, and reviews/builds a trusted runner image.
3. `python -m core.sandbox` looks up that PoC in the selected run's ledger, verifies
   its hash, and writes a **new** `reports/submissions/sandbox-<uuid>/run_sandbox.sh`.
   It does not call a runtime, change verdicts, mutate the ledger, or overwrite plans.
4. Analyst reviews that script, immutable local image ID, mounts, PoC arguments,
   source identity and runtime controls. Analyst alone launches it on a disposable
   Linux VM with no secrets. Rootless Docker/Podman preferred. Treat daemon access
   as privileged host access; do not run untrusted containers on a shared host.
5. Container produces an observation, not a finding verdict. Analyst correlates
   bounded output, exit status, image ID, input/PoC hashes and positive/negative
   controls before accepting a result. Paired result ingestion is now explicit via `submit-runtime`; see the runtime contract.

Containers share the VM kernel: **not a VM-grade barrier against hostile malware**.
Keep kernel/runtime patched and default seccomp/LSM profiles enabled. If any required
control cannot be enforced, do not execute; record `needs_validation`. No automatic
installation, build, pull, network enablement or weakened fallback.

## 2. Image and runtime profile

`sandbox/Dockerfile.runner`: Alpine 3.24.4, Python 3, GCC + musl headers, Node.js,
and `patch`; no npm dependencies, downloader or target-controlled build steps.
Only `sandbox/` is the build context, never repo root (which may contain `.env`).
Base tag and APK versions are not digest-pinned yet; analyst must record actual
base/package versions and use the resulting **local content-addressed image ID**.
Build is a separate, explicit trusted provisioning step that needs registry/APK
network access; runtime never does. PE files cannot run on this Linux image.

| Boundary | Enforced by generated script / runner |
|---|---|
| Network | `--network none`; container's own loopback only; no host network, ports or DNS services |
| Files | Read-only root/toolchain; only `/input` directory and `/poc/poc.py` bind-mounted read-only; no repo, home, env, Docker socket or output-directory mounts |
| Nested host mounts | Input bind uses `bind-recursive=disabled` on Docker (API 1.45+) and `bind-nonrecursive` on Podman; an engine that rejects the option fails closed, so no silent downgrade to recursive mounts |
| Identity | UID/GID 10001; all capabilities dropped; no-new-privileges; default seccomp/LSM, private PID namespace, IPC disabled |
| Writable scratch | `/scratch` tmpfs only, 32 MiB, mode 1777 sticky (`uid/gid` tmpfs options are not available on every engine version; the container has a single non-root UID, so sticky world-writable adds no boundary loss); `nosuid,nodev`; `exec` deliberately enabled for compiling/running C fixtures. Podman also sets `--read-only-tmpfs=false`, otherwise `/tmp`, `/var/tmp` and `/run` would get unbounded-ish writable tmpfs beside the capped scratch |
| Memory / CPU | 128 MiB, memory+swap 128 MiB, 0.5 CPU; CPU rlimit 15 s per process |
| Processes / file limits | 32 tasks, 64 open files, 16 MiB per file, no core dumps |
| Wall clock | Wrapper 20 s; host watchdog kills the existing container at 30 s, including children that escape process groups or kill the wrapper. The script creates the container first and only then arms the watchdog, so a slow create/start cannot outlive the deadline; cleanup removes a container whose start never happened |
| Environment | `/usr/bin/env -i`; only fixed PATH/HOME/TMPDIR/LANG; runner child repeats exact allowlist; Python `-I -B` |
| Output | Wrapper drains combined stdout/stderr with 64 KiB cap; runtime logging disabled; no target-writable host result mount. Attached output is additionally collected by the **host** script into a temp file under `ulimit -f 64` (~32 KiB hard cap), then only 16 KiB is shown. This matters because the PoC shares UID 10001 with the wrapper and can write to `/proc/1/fd/1`, bypassing the in-container cap |
| Image identity | Required `sha256:<64 hex>` local image ID; `--pull=never`; never execute a mutable tag |

The outer watchdog also cleans up on shell exit/signals. Forced host termination,
VM freeze, runtime/daemon hang or watchdog failure remains an operational blocker,
not a guarantee. Review the VM after abnormal termination. No host-credential env
forwarding is used; the Docker client may still use its normal local connection
configuration, so select a **local** engine context and verify it before launch.
Runtime enforcement differs under rootless/cgroup/Podman/Desktop versions: inspect
limits and mounts with a trusted benign control before any untrusted PoC. Default
seccomp is never unconfined. No automatic compatibility fallback.

## 3. Explicit preparation and launch

Trusted image provisioning (not run by the CLI):

```sh
docker build -f sandbox/Dockerfile.runner -t caecilia-runner:m5 sandbox/
docker image inspect --format '{{.Id}}' caecilia-runner:m5
```

Then prepare only, with the actual image ID:

```sh
python -m core.sandbox target-01-c-overflow \
  --workspace rea-workspace --run RUN_ID \
  --input rea-workspace/target-01-c-overflow/input \
  --image sha256:REPLACE_WITH_REAL_64_HEX_IMAGE_ID
# Optional: --engine podman (requires equivalent flags/enforcement).
```

Generated file lives in the selected run's reports/submissions, adjacent to other
submissions, not inside an already-hashed test submission. Repeat preparation writes
a new UUID directory. Requires existing `test_complete`, regular bounded PoC with
matching ledger hash, dedicated input directory, no links/junctions/special files,
max 1000 entries / 64 MiB input. Containment uses existing stable-tree checks, not
race-proof descriptor traversal. Freeze source/PoC before review and execution;
read-only mounts do not prevent another host process mutating files. No input hash
manifest/snapshot is recorded yet; human records/verifies this before launch.

Run generated script manually with POSIX `sh` on Linux/WSL, using paths visible to
the selected local Linux runtime. Windows-generated drive paths intentionally fail
Linux-path checks until INPUT_DIR and POC_FILE are remapped. Spaces/apostrophes are
shell-quoted; comma-containing mount paths are rejected. Example:

```sh
INPUT_DIR=/mnt/c/approved-fixture/input \
POC_FILE=/mnt/c/approved-run/reports/submissions/test-ID/poc.py \
sh /path/to/run_sandbox.sh
```

No PoC flags are implicit: reviewed arguments after script name are forwarded
verbatim to `poc.py` (no shell evaluation). Some generated PoCs default to static
inspection. Do not automatically pass `--execute`; reviewer must inspect its
meaning and Linux `/input`/`/scratch` paths first. Existing PoCs with hardcoded host
paths need a separate reviewed submission, never edit archived evidence silently.
Use native tools from PATH; copy fixtures to `/scratch` if a build writes next to
source. Never enable network to install Node packages; add reviewed dependencies to
a separate trusted image ahead of time if needed.

Runtime differential context mode is now available in the runner; see
[DESIGN-RUNTIME.md](DESIGN-RUNTIME.md). Rebuild the trusted image and regenerate
old scripts before using it. `docker create` output is suppressed so stdout contains
only the observation JSON; collector metadata remains on stderr. No container or
patch execution is automatic.

## 4. Observation semantics and limits

`sandbox/run_poc.py` runs only inside the container and emits one JSON observation:
`schema`, `outcome` (`exit`, `signal`, `timeout`, `output_limit`), `exit_code`,
`signal`, `elapsed_seconds`, bounded combined `output`, `verdict: needs_validation`.
Runner setup failure yields `runner_error`. Shell returns child status (negative
signal becomes 128+signal), timeout 124, runner/output error 125. Docker 125/126/127
or a 137 exit is ambiguous without runtime evidence (OOM, watchdog, signal, missing
entrypoint etc.); never label those automatically as target crashes.

Host collection is bounded but not attested: a PoC that floods output dies on `SIGXFSZ`
and the collected byte count still reports how much reached the host, so a truncated or
aborted collection must never be read as a clean PoC result. Exit 0 proves only PoC
process success. Target crash caught by a child subprocess
might still yield PoC exit 0, while PoC can fabricate output. Claims of exploit,
patch efficacy and authorization remain analyst decisions. Wrapper shares UID with
PoC and can be killed; output is bounded under normal wrapper operation, not an
unforgeable attestation or a hard host-log cap if wrapper is bypassed. Host watchdog
and container resource limits remain the external controls. Future trusted host
supervisor must capture/cap output independently, inspect OOM state and promote only
allowlisted regular evidence after container termination. Do not redirect output
unboundedly to host files; keep it transient for this foundation.

## 5. Later patch-validation path (not implemented)

- Mount archived `patch.txt` read-only at `/patch/patch.txt` after hash check.
- Trusted harness copies approved sources into a fresh bounded `/scratch` tree.
- Reject absolute/traversal patch paths and symlinks; dry-run patch application;
  never execute target Makefile/npm hooks automatically.
- Compile original and patched C with a fixed reviewed toolchain/flags, run identical
  benign/boundary controls in separate fresh containers; Node test dependencies must
  already exist in the trusted image. Keep network disabled even for web tests;
  server/client share only that container's loopback.
- Save hashes, applied patch, compiler status, control results and bounded runtime
  evidence through a trusted host collector, separate from LLM assertions. No
  retroactive mutation of archived verdicts or earlier run history.

## 6. Acceptance and current proof

Local stdlib tests check generation only, preserved ledger, unique plan directories,
hash/gate/link rejection, shell quoting, required flags, create-before-watchdog order,
engine-specific mount/tmpfs options, host output cap, and mocked wrapper success,
signal, timeout/output-limit behavior. They never execute target code. Generated
shell syntax was reviewed by hand only: the host has neither a container runtime nor
a WSL distribution, so `sh -n`, image build, and every runtime control remain
**untested**. Container build/runtime isolation, seccomp/cgroup enforcement, network
denial, read-only writes, process/memory bombs, delayed-start watchdog behavior and
watchdog cleanup still need benign controls in a provisioned disposable Linux VM
for broader runtime coverage beyond the analyst-reported M5 foundation checks.

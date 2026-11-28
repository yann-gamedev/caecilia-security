# Contributing to caecilia-security

Help make evidence-first AI security review safer, clearer, and easier to reproduce.
Useful first contributions include documentation fixes, small adapter tests,
redaction regressions, and coverage-gap reports. Discuss larger adapters in an
issue before adding dependencies or changing the ten-field envelope contract.

Read our [Code of Conduct](CODE_OF_CONDUCT.md), [architecture](docs/DESIGN.md),
and [roadmap](docs/ROADMAP.md). Use only owned artifacts or explicitly authorized
local fixtures. Never attach real credentials, customer code, private infrastructure,
raw engagement reports, or a runnable hostile sample to a public issue or PR.

## Local setup

Requirements: Git and Python 3.11+. CI currently runs Python 3.12 on Linux.
No pip dependencies or package installation are required.

```sh
git clone https://github.com/yann-gamedev/caecilia-security.git
cd caecilia-security
python -B -m unittest discover -s tools -p 'test_*.py'
python -B tools/ci_gate.py .
```

Use `python3` if that is your interpreter name. Windows supports static adapters,
ledger, agent loop and Markdown reports. Sandbox launch requires a local Linux
container runtime (Docker/Podman; WSL/Desktop paths need explicit mapping).
Optional Nmap/binutils are only needed for their respective adapters.

### Agent setup (no installer required)

The agent is a Python module plus the checked-in contracts `.agents/AGENT.md`
and `.agents/SKILL.md`, not a background service. Inspect those files first.
Start with the mock; it proposes artifacts but never applies/executes them:

```sh
python -B -m core.agent_loop tools/fixtures/vuln_app.c --workspace rea-workspace/contributor-dry-run
```

For live model calls, copy `.env.example` to `.env` and edit `CAECILIA_API_KEY`
locally. Never paste the key into an issue or commit. Default gateway/model:
`https://api.tokenflow.id/v1`, `deepseek-v4.1-flash-1017-mod`; editable via
`CAECILIA_API_BASE` / `CAECILIA_API_MODEL` in `.env` or process environment.

**Live mode sends source to your configured provider and may incur API charges.
Use it only with the code owner's permission.** Both `--live --allow-source-upload`
are required; missing consent fails before run creation. Detected secret/credential
lines are masked in memory, but redaction is best-effort and may miss sensitive data.
Review selected input and provider before opting in. Tests never need API credentials.
See [agent loop design](docs/DESIGN-AGENT-LOOP.md).

### Sandbox setup and manual launch

Read [DESIGN-SANDBOX.md](docs/DESIGN-SANDBOX.md) before running any target code.
Use a disposable Linux VM without secrets, a patched local runtime, and a reviewed
image. Building is an explicit provisioning action, not performed by the CLI:

```sh
docker build -f sandbox/Dockerfile.runner -t caecilia-runner:m5 sandbox/
docker image inspect --format '{{.Id}}' caecilia-runner:m5
```

Prepare a script using an existing `test_complete` run and the actual image ID:

```sh
python -m core.sandbox TARGET_ID --run RUN_ID \
  --input rea-workspace/TARGET_ID/input \
  --image sha256:REPLACE_WITH_REAL_64_HEX_IMAGE_ID
```

Review the generated `run_sandbox.sh`, mounts, image, PoC arguments and hashes.
Only then run it manually with `sh /path/to/run_sandbox.sh`. No automatic
`--execute` is added. Do not weaken network/resource/read-only controls to make a
fixture work. If controls are unavailable, record `needs_validation` and stop.
Exit 0 or a model's `confirmed` is not proof of exploit or patch efficacy.

## Issues and pull requests

1. Search existing issues. Use the bug/feature templates; include expected versus
   actual behavior and a minimal synthetic reproduction, not sensitive evidence.
2. Fork and create a focused branch. Keep source, contract, tests, and design docs
   consistent. Do not mix unrelated cleanup or generated reports into a PR.
3. Keep Python stdlib-only where possible. Propose external tools/dependencies and
   license/provenance changes before introducing them. Never import third-party
   project prompts as trusted instructions.
4. Add regression tests for behavior/security-boundary changes. Preserve path
   containment, budgets, redaction, fail-closed gates and append-only history.
5. Run the checks below, then open a PR explaining intent, test results, coverage
   gaps, and user-visible changes. Do not call untested behavior production-ready.

```sh
python -B -m unittest discover -s tools -p 'test_*.py'
git add <reviewed-files>
python -B tools/ci_gate.py --staged
git diff --cached --check
```

Optional local hook: `python tools/install-hook.py` (refuses an existing hook).
The hook scans staged Git blobs; CI scans the tracked HEAD snapshot. High/Critical
matches block. Medium generic API-key/password rules and binary content are known
coverage limits. See [CI policy](docs/DESIGN-CI.md). Never add an exemption merely
to silence a new hit; exact-hash fixture exemptions require explicit review.

Do not commit `.env`, `scope/`, `rea-workspace/` outputs, API replies, or credentials.
Review/redact AI reports before sharing. Include test output summaries rather than
raw logs when logs could contain target data.

## Security and community reports

Do not report an unpatched security issue publicly. Use the repository's **Security
> Report a vulnerability** option if private reporting is enabled. If unavailable,
open an issue asking for a private contact **without technical details, secrets, or
exploit material**. Maintainers will arrange a private channel. Normal bugs belong
in the bug template. Community conduct concerns use the same private-contact path.

Contributions are licensed under the repository's [MIT License](LICENSE). By
submitting a contribution, you confirm you have permission to contribute it.

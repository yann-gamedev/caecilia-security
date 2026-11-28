# M7 — Offline CI and pre-commit gate

Status: **Completed (v1)**. Single policy engine `tools/ci_gate.py` wraps the existing
Phase 2 `StaticAuditTool` (not Phase 1 triage). No LLM, source execution, network
verification, dependency installation, or exploit testing in the gate.

## GitHub Actions

`.github/workflows/caecilia-scan.yml` runs on push and pull_request, not
pull_request_target. Read-only contents permission, no persisted checkout credentials,
SHA-pinned checkout/setup-python, Python 3.12, 10-minute job limit, no third-party
Python dependencies. Gate scans the checked-out root's **tracked HEAD tree**,
including dotfiles; not ignored `.env`, engagement output, dependencies or home.
Regression tests follow. No raw reports/artifact uploads/cache of source snapshots.
GitHub setup/checkout itself requires network; static scan does not.

GitHub-hosted ephemeral runner only: do not use a secret-bearing self-hosted runner
for untrusted PRs. PR code includes Python tooling/tests and can alter them; require
review/CODEOWNERS and protected-branch required status checks for gate/policy/workflow
changes. A repository-controlled workflow cannot defend against maintainers who can
modify its own gate. No privileged event, write token, deployment or cloud secrets.

## Local opt-in hook

```sh
python tools/install-hook.py
# Review installed hook. Dry-run (same gate, no commit or hook modification):
python tools/ci_gate.py --staged
```

Installer honors `git rev-parse --git-path hooks/pre-commit` (including worktrees /
core.hooksPath), records current Python interpreter, refuses to overwrite an existing
hook. Existing hook managers need explicit integration, not silent replacement.
Git invokes pre-commit at repo root; shell delegates to Python. Interpreter must
remain installed. Local hook is advisory/bypassable (`--no-verify`); server branch
protection is authoritative. Installing is explicit, not a side effect of checkout.

Pre-commit reads changed added/copied/modified/renamed **index blobs** with NUL-safe
Git output, not working-tree content. Partial staging works. Deletions ignored;
unmerged index, submodules/symlinks or unsupported paths fail closed. Default mode
reads HEAD blobs, covering the whole tracked root (not just PR diff). Git blob IDs
are safe `cat-file` arguments; no checkout filters, hooks or source code run.

## Policy, scope and fail-closed behavior

Each blob is flattened into a disposable temp scan directory, retaining suffix only.
This avoids `static_audit.SKIP_DIRS` hiding tracked secrets under e.g. reports/.
Reports stay temporary and are removed on completion; no matched secret or original
path printed. Logs identify blocked blob ID and High/Critical counts only.

- Exit 0: no High/Critical hits and complete configured rule scan.
- Exit 1: High/Critical candidate(s). No credential verification; false positives
  require human review. This is a preventative policy decision, not a proven leak.
- Exit 2: Git/policy/read/rule error, unsupported entry or incomplete scan.
- Medium/Info are nonblocking. Generic API-key/password rules currently have Medium
  severity: this gate does **not** catch every credential or bad practice. No regex
  can prove absence of secrets; never replace review with a PASS result.
- Max 4 MiB/blob, 64 MiB snapshot, 20000 entries, 30-second Git command timeout;
  oversized content or long-line/output/High-Critical rule-hit scan caps fail.
  Medium/Info per-rule saturation alone is advisory, not incomplete blocking-rule coverage. Binary files are
  skipped and counted, not declared clean. Lexical graph caps are advisory because
  the graph is not the secret scan and does not truncate rule evaluation.
- No source history scan, runtime hardening proof, binary extraction or external
  secret validation. Scanner produces a ten-field envelope internally; never
  changes finding severity or audit history for CI convenience.

`.caecilia-ci.json` contains **exact path + SHA-256 + reason** exemptions for three
reviewed pre-existing documentation/positive-control fixtures that deliberately
contain synthetic secret-shaped examples. Whole-file hash is over Git blob bytes,
not Windows working-tree CRLF; any change invalidates that exemption and fails.
No directory glob, entropy suppression, automatic baseline update, or live keys in
policy. Review exempt file changes before refreshing hashes. Gate still scans the
policy itself. Policy comes from the same snapshot as scan (index for hook, HEAD
for CI); never from an unstaged policy edit. Removing or widening policy requires
review; do not auto-exempt new hits to make CI green.

## Local proof and limitations

Tests use disposable Git repositories: staged secret/clean worktree blocks; staged
clean/secret worktree passes; HEAD scan; deletion; exact-hash exemption; changed
exemption rejects; line cap rejects; installer refuses overwrite. No real secret
or target execution. Current repo staged gate is dry-run before commit.
Actual GitHub Actions execution and hook invocation by Git on Linux remain separate
runtime checks; YAML/engine logic tested locally, not evidence of a remote CI run.

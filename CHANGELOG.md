# Changelog

Notable changes to caecilia-security. This project uses semantic versioning for
published releases; the v1.0.0-beta entry below is prepared release notes, not proof that
a Git tag or GitHub release has already been published.

## [1.0.0-beta] — Foundation & AI Agent Loop (prepared)

First foundation release: evidence-first security workflows, deterministic adapters,
reviewable AI proposals, and offline repository gates. MIT licensed; Python 3.11+
stdlib-only core. GitHub CI targets Python 3.12 on Linux.

### Beta trust-boundary fixes

- Explicit `run_mode` provenance on new runs; mock verdicts use `mock_confirmed` /
  `mock_disproved`, never production-shaped confirmations. Legacy unlabeled runs
  remain unverified and are not retroactively relabeled.
- Live source upload requires `--allow-source-upload`; secret/credential source
  lines are masked in-memory using envelope locators plus local scanner rules.
- `submit-runtime` ingests paired analyst logs with strict artifact identities and
  a differential oracle. Only a live run satisfying the complete original-trigger /
  patched-clean contract can receive `verified`; incomplete tests stay
  `needs_validation`. Analyst logs are evidence, not cryptographic attestations.

### Added

- **REA methodology:** Dissect, Analyze, Improve, Test contracts with explicit
  evidence gates and data-only engagement workspaces.
- **Unified JSON envelope:** ten stable fields, bounded summaries, redacted scanner
  candidates, explicit truncation, and raw-evidence pointers.
- **Static and passive adapters:** format/hash/metadata triage, secret/config
  scanning, lexical source/sink/control candidates, scope-gated Nmap integration,
  and read-only verification checks.
- **Run orchestrator:** gated phase state, bounded evidence drill-down, explicit
  run IDs, hashed Improve/Test submissions, and preserved audit history.
- **AI agent loop:** mock mode by default, configurable OpenAI-compatible live
  gateway, ISO-8601 server context, strict four-tag parser, HTTP 429/5xx backoff,
  and up to two parser self-correction retries. Every raw reply is archived.
- **M5 sandbox foundation:** minimal Python/GCC/Node image definition, non-root
  read-only mounts, network isolation, resource/time/output limits, and generated
  human-reviewed Docker/Podman scripts. Analyst reported Linux fork-bomb
  containment and isolated buffer-overflow PoC execution; runtime logs were not
  ingested into the ledger.
- **M6 Markdown renderer:** selected-run executive summary, per-artifact identity,
  scanner metrics/candidates, inert AI analysis, and claim/verification separation.
- **M7 CI gate:** SHA-pinned GitHub Actions, High/Critical blocking static audit,
  tracked-HEAD scanning, opt-in staged-index pre-commit hook, fail-closed scan
  errors, and exact-hash reviewed synthetic-fixture exemptions.
- Contributor guide, community conduct policy, bug/feature issue forms, project
  badges, and discoverability metadata.

### Security boundaries and known limits

- AI verdicts are submitter assertions, not independent verification. Mock and
  legacy runs cannot become verified; live runs require complete differential logs.
- The CLI never automatically applies patches or executes PoCs/containers.
  Runtime ingestion checks analyst-provided evidence but cannot prove logs were not
  fabricated. Automatic patch builds and cryptographic attestation remain deferred.
- Live mode requires explicit upload consent. Secret redaction is best-effort;
  owner permission, provider review, and API credentials/cost management are required.
- CI detects configured patterns, not every secret: generic API-key/password rules
  currently have Medium severity and are nonblocking; binary content is skipped.
  Hooks are bypassable; protected-branch required checks need maintainer setup.
- Container isolation shares a kernel; use a disposable secret-free Linux VM and
  review runtime controls. Do not treat an exit code or model claim as proof.
- PDF output, deep native/mobile parser integrations, and additional HTTP metadata
  adapters remain deferred (M2/M3 are not marked complete).
- No automatic secret scrubbing of AI-authored reports; redact before sharing.

### Validation

Local regression suite and CI-gate results are recorded in the release-preparation
commit's maintainer report. GitHub Actions status is visible on the repository's
Actions tab; local tests alone do not establish remote CI success.

[1.0.0-beta]: https://github.com/yann-gamedev/caecilia-security/releases/tag/v1.0.0-beta

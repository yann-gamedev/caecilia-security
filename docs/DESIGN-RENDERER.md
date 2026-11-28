# M6 — Consolidated Markdown report renderer

Status: **Completed (Markdown v1)**. Stdlib only, no LLM/network calls, no PDF,
no execution of source, patch, PoC, sandbox or external renderer.

## Flow and acceptance gate

`python caecilia.py generate-report TARGET_ID --run RUN_ID [--workspace rea-workspace]`

1. Validate target/run identifiers; require an existing ledger. Select the explicit
   run only under the existing `RunLedger` exclusive lock; do not select latest,
   discover arbitrary files, create a run or modify ledger/state.
2. Require ordered successful Dissect/Analyze phases and stable state `completed`,
   `improve_complete` or `test_complete`. Analyze-only reports are allowed and
   clearly disclose absent Improve/Test. Unknown, pending, blocked, interrupted,
   malformed or missing runs fail before any output is created.
3. Follow only recorded successful triage/static_audit tool IDs to run-local
   `<artifact-id>/reports/{triage,static_audit}.json`. Validate the ten-field
   envelope and its tool/phase/target/status identity; max 1 MiB per JSON, 10
   tools per phase. All envelope fields appear as identity, summary, metric
   tables, scanner candidates, suggestions, status/truncation, artifact pointers.
   No raw-report pointers are expanded.
4. Read and verify the SHA-256 and byte size of recorded Improve/Test submissions
   (1 byte–4 MiB each). Include `analysis.md` only. Patch and PoC bytes are checked
   for integrity, never executed or included in the report body. Missing or
   changed recorded artifacts fail; do not silently replace them with other files.
5. Render at most 8 MiB UTF-8 with an actual UTC generation timestamp. Exclusively
   create `<workspace>/<target-id>/final_report_<run-id>.md`. Existing output is
   never overwritten. No ledger mutation or new findings. To re-render, analyst
   archives/renames the previous report explicitly first.

## Report structure

```text
# Executive Security Report — <target-id>
## Executive Summary
## 1. Target Identity
## 2. Security Posture Summary
### triage — <artifact-id>
### static_audit — <artifact-id>
#### Scanner Candidates
#### Coverage and Next Steps
## 3. AI Findings & Analysis
## 4. PoC / Verification Status
## 5. Provenance & Limitations
### Source References
```

Identity comes from Phase 1 `sha256`, `size_bytes`, recorded `artifact_name`, and
artifact/engagement IDs. New analyses store the original filename in the existing
ledger tool entry, without changing the envelope contract. Legacy runs did not
record the exact original name: print `Not recorded (legacy run)`, never guess from
a normalized/truncated ID or re-read mutable current input. Directory identity is
the engagement ID, not a fabricated aggregate directory hash.

Executive summary states artifact count, Phase 2 metric-entry count and scanner hit
count. Full metric tables include `rules_total`, `rules_failed`, severity/rule hit
counts, skipped files and scan coverage. Candidate counts are not vulnerabilities;
no invented risk rating or AI executive rewrite. Larger prose stays in AI section.

## Verdict semantics

Current Test verdict is a **submitter_assertion** (or **mock_assertion**). Report
shows run_mode, submitted verdict/source/executed_by_cli separately from verification.
`submit-runtime` supports [paired analyst logs](DESIGN-RUNTIME.md). Renderer rechecks
archived log hashes, schema, PoC/patch identities and differential before displaying
`verified`; cached ledger status alone is never sufficient. Mock/legacy runs stay
`needs_validation`. This is not cryptographic attestation: log authenticity and patch
application remain analyst responsibilities. A plain AI `confirmed` proves nothing.
`improve_complete` and Analyze-only reports explicitly show Test not submitted.

## Trust boundaries and disclosure

- All paths pass existing `contained()` checks: no traversal, symlink/junction or
  cross-target reads. Local tree must be stable; existing helper is not race-proof
  descriptor-relative filesystem confinement. Keep workspace access restricted.
- Bound all reads. Envelope schema/identity checked; submitted artifact size/hash
  checked. Envelopes have no hashes recorded in the ledger yet; do not claim those
  were integrity-verified. Provenance lists run-relative sources, not active links.
- AI Markdown appears verbatim in a dynamically long code fence (longer than every
  backtick run in its body), labeled **untrusted AI-authored analysis**. Prevents
  embedded HTML/remote images/links from activating in normal GFM readers. Scalar
  table text and refs are HTML/Markdown escaped, with line breaks collapsed. Scanner
  findings are literal JSON, never interpreted instructions or HTML.
- This fence is intentional: v1 preserves findings without a new Markdown-sanitizer
  dependency. It does not produce styled AI headings; a trusted sanitizer can follow
  if formatted AI prose is needed. Do not use an unsafe Markdown renderer.
- AI may repeat dummy or real secrets despite scanner redaction. Final Markdown
  is sensitive and remains in git-ignored workspaces; human review/redaction before
  distribution is required. No claim of automatic secret scrubbing. API settings,
  raw evidence and current source are never read by renderer.
- Tests cover real fixture Analyze/Improve/Test handoff, CLI gate rejection,
  legacy filename gap, escaped hostile text, changed artifact hashes, unknown run,
  read bounds and exclusive output. M5 runtime validation remains independent.

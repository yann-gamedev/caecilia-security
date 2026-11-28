# Design — Agent Loop (`core/agent_loop.py`)

Status: **mock by default; `--live` calls `deepseek-v4.1-flash-1017-mod`** via the
OpenAI-compatible tokenflow gateway (`https://api.tokenflow.id/v1`) over stdlib `urllib`. Live mode is not yet verified
against the real API in this repository.

## 1. Goal

One script drives `caecilia.py` through the full four-phase cycle. It is the
*player*, the CLI is the *referee*: the loop only proposes; the CLI gates,
archives, hashes and records. The loop gets no extra authority over the
ledger. Every write goes through the same `submit-*` commands a human would use.

```mermaid
flowchart LR
  A[agent_loop] -->|subprocess: analyze| B[caecilia.py]
  B --> L[(ledger.json<br/>completed)]
  A -->|read bounded| E[triage.json<br/>static_audit.json]
  E --> P[prompt = AGENT.md + SKILL.md + envelopes + file + evidence]
  P --> M[mock_llm / live_llm]
  M --> X[strict XML parse]
  X -->|temp files| S1[submit-improve]
  S1 --> S2[submit-test]
  S2 --> L2[(ledger.json<br/>test_complete)]
```

## 2. Steps

| # | Step | Mechanism | Fails closed when |
|---|---|---|---|
| 1 | Analyze | `subprocess.run([python, caecilia.py, analyze, <target>, --target-id, <id>])` | exit ≠ 0 (blocked, partial, interrupted) |
| 2 | Find run | diff run ids in `ledger.json` before/after; exactly one new run | 0 or >1 new runs (concurrent writer) |
| 3 | Read envelopes | `<run>/*/reports/{triage,static_audit}.json`, `contained()` + `read_json` 1 MiB cap | no `static_audit.json`, symlink, oversize |
| 4a | Attach source | every text file under the audited root (run-local `audit-input/` for a file target, else `input/`/dir) with ≤500 lines and ≤256 KiB, max 20 files / 1 MiB total, as `<file path="…">` | binary, oversized or over budget files are skipped and counted |
| 4b | Evidence | per unique `static_audit` ref `reports/static_audit.raw#<file>:<line>` ±10 numbered lines from that source; otherwise fall back to `core.workflow.evidence` (report context) pinned to this run, max 50 | prompt > 2 MiB; unreadable ref becomes `[evidence unavailable: …]` |
| 4c | Context | prompt states `Current Server Time: <UTC ISO-8601>` and patch rules: `git apply`-able unified diff with `--- a/<path>` / `+++ b/<path>`, or whole changed functions under `// file: <path>` | — |
| 5 | Call LLM | `mock_llm` (default) or `live_llm` (`--live`), both `messages -> str` (OpenAI chat list) | live: missing key, 4xx, timeout 600 s, unexpected body; 429/5xx/connection errors retried after 2, 4, 8 s, then fail |
| 5b | Archive raw | every reply written to `<run>/<id>/reports/submissions/llm-<uuid>/llm_raw.txt` **before** parsing, `open("xb")`, never overwritten | parse failure message names the last file |
| 6 | Parse | strict four-tag grammar, §3; on error the rejected reply plus the parser error go back as the next turn, max 2 corrections (3 replies) | still invalid after 3 replies; **nothing is submitted** |
| 7 | Submit | write to a temp dir (`open("x")`), `submit-improve`, then `submit-test` | CLI gate/size/duplicate rejection |

`target-id` is computed with the CLI's own `_default_target_id` and passed
explicitly to `analyze`, so the loop and the CLI never disagree on the folder.

## 3. Parsing strategy

The model must return **exactly** this, in this order, with only whitespace
between blocks:

```xml
<analysis>Markdown report</analysis>
<patch>fixed source or unified diff</patch>
<poc>Python PoC script</poc>
<verdict>confirmed|disproved</verdict>
```

Rules, all enforced before any file is written:

1. Each of the 8 literal tags (`<analysis>`, `</analysis>`, …) occurs exactly once
   in the whole response. A tag name inside another block's content, such as code
   that contains the string `</patch>`, is rejected as ambiguous, not guessed.
2. `re.fullmatch` over `\s*<analysis>(.*?)</analysis>\s*<patch>…<verdict>(.*?)</verdict>\s*`
   with `re.S`: preamble, trailing chatter, wrong order or missing blocks all fail.
3. `analysis`, `patch`, `poc` must be non-empty after stripping whitespace.
4. Live `verdict` must be `confirmed` or `disproved`; mock assertions are stored as
   `mock_confirmed` / `mock_disproved` by parser and CLI ledger gate.
5. A block wrapped entirely in one Markdown fence (` ```lang … ``` `) in `patch`
   or `poc` is unwrapped once. LLMs do this habitually; no other rewriting.
6. No XML parser: the content is code and Markdown, not well-formed XML
   (`<`, `&` and `<stdio.h>` are legal). Literal tag matching is simpler and stricter.

Rejection is all-or-nothing: an invalid response leaves the run at
`completed`, so it can be retried with a new model response.

## 4. Trust boundaries

- **Model output is data.** Patch and PoC are copied, never imported, compiled,
  applied or run. The CLI records `executed_by_cli: false`.
- **Verdict is an LLM assertion.** It is stored as `verdict_source:
  submitter_assertion`. A model that never ran the PoC can't confirm anything.
  Treat the value as a hypothesis until a human reruns the PoC in a lab.
- **Envelopes are untrusted.** Finding snippets and file names come from the
  target. In the prompt, `<` is escaped as `\u003c` (still valid JSON), so target
  text can't close the `<untrusted_envelope>` wrapper or forge tags.
- **Source privacy gate.** `--live` requires `--allow-source-upload` before any
  run is created or API config read. `run(..., run_mode="live")` enforces consent too.
  Source lines marked secret/credential by `static_audit.json` locators are replaced
  in prompt memory with `/* <REDACTED BY CAECILIA GATE> */`. Local secret rules also
  rescan full attached text to cover capped findings and multiline private keys.
  Source excerpts use the same mask; unusable secret locators fail closed. Original
  files remain unchanged. Redaction is best-effort, not comprehensive secret discovery.
- **Structure escaping.** Reserved prompt tags become `&lt;name`; ordinary code
  remains intact except masked credential lines. Never reconstruct masked values.
- **What leaves the machine (`--live --allow-source-upload`).** Contracts, envelopes,
  and redacted source/evidence go to the configured gateway (default `api.tokenflow.id`).
  Raw binaries stay local. Permission is required even after redaction: sensitive
  data may not match any rule. API key comes from process env or ignored `.env` and
  is sent only as Authorization. No live API calls are needed for regression tests.
- **Run provenance.** New ledgers record `run_mode` (`mock` or `live`) at creation.
  Mock parser/ledger normalize assertions to `mock_confirmed` / `mock_disproved`;
  old unlabeled runs are never assumed live or retroactively relabeled.
- **Live replies.** `finish_reason` other than `stop` (e.g. `length`) is appended
  to the archived reply, so the strict parser rejects it visibly.

## 5. Known gaps (deliberate)

| Gap | Effect | Upgrade path |
|---|---|---|
| Large sources not attached | Files >500 lines get only ±10-line evidence around lexical hits; logic bugs there stay invisible | Chunk by function, or raise limits per engagement |
| Directory targets read live `input/` | Source in the prompt may differ from what was audited if `input/` changes mid-run | Copy directory input into the run like file input |
| Self-correction fixes format only | Corrections are asked for on grammar errors, not on wrong content; each correction resends the whole prompt (cost ×N) | Content checks (e.g. `git apply --check`) as a further correction trigger |
| Patch format is requested, not enforced | A header-less diff still parses and is submitted | Validate `--- a/` / `+++ b/` headers in `parse_response` if the model drifts |
| Raw reply outside the ledger | `llm_raw.txt` is a file, not hashed/recorded in `ledger.json` | Add a `response` role to `submit-improve` if audit needs it |
| `.env` parser is minimal | `KEY=VALUE` lines, `#` comments, outer quotes stripped; no `export`, no multiline | Swap for a real dotenv reader if configs grow |
| Fixed backoff schedule | `Retry-After` is ignored; worst case adds 14 s plus 4 × 600 s timeouts | Honour `Retry-After` if the gateway sends long ones |
| One analysis for all findings | Multi-finding targets share one patch | One prompt per finding once the context is per-finding |

## 6. Usage

```bash
python3 core/agent_loop.py <target> [--workspace rea-workspace] [--target-id ID] [--live --allow-source-upload]
```

`<target>` is a file, a directory, or a bare engagement id under
`rea-workspace/` (e.g. `target-01-c-overflow`, which uses its `input/`).

| Mode | LLM | Network | Requires |
|---|---|---|---|
| default | `mock_llm`: fixed MOCK reply, verdict `mock_confirmed` | none | — |
| `--live --allow-source-upload` | `live_llm`: `POST {CAECILIA_API_BASE}/chat/completions`, model `CAECILIA_API_MODEL`, single user message, `max_tokens` 65536, non-streaming | yes | `CAECILIA_API_KEY` set; checked before any run is created |

Live config: `cp .env.example .env`, then fill `CAECILIA_API_KEY`. Defaults are
`CAECILIA_API_BASE=https://api.tokenflow.id/v1` and
`CAECILIA_API_MODEL=deepseek-v4.1-flash-1017-mod`. Process env vars with the same
names override `.env`. `.env` is git-ignored; never commit a key.

Both modes write a real ledger entry and `llm_raw.txt`. Use a scratch
`--workspace` for dry runs to keep engagement ledgers clean. A live verdict is
still a `submitter_assertion`: the model did not run the PoC.

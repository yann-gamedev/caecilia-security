# Design — Agent Loop (`core/agent_loop.py`)

Status: **boilerplate, mock LLM**. No API key, no network, no model call.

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
  E --> P[prompt = AGENT.md + SKILL.md + envelopes]
  P --> M[call_llm — mock]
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
| 4 | Build prompt | contract files + format spec + envelopes in `<untrusted_envelope>`, then one `<evidence context="<evidence_ref>">` per unique `static_audit` finding ref (max 50) via `core.workflow.evidence` pinned to this run | prompt > 2 MiB; unreadable ref becomes `[evidence unavailable: …]` |
| 5 | Call LLM | `call_llm(prompt: str) -> str`; mock today | — |
| 5b | Archive raw | reply written to `<run>/<id>/reports/submissions/llm-<uuid>/llm_raw.txt` **before** parsing, `open("xb")`, never overwritten | parse failure message names the file |
| 6 | Parse | strict four-tag grammar, §3 | any grammar violation; **nothing is submitted** |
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
4. `verdict` must be exactly `confirmed` or `disproved`.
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
  Evidence text is HTML-escaped (`<` → `&lt;`), so `</evidence>` or `<poc>` inside
  a target file is inert; the format spec tells the model about the escaping.
- **What leaves the machine.** Only the contract files and 10-field envelopes,
  whose secrets are already redacted. Raw evidence (`*.raw`, `strings.txt`,
  inputs) stays out of the prompt. Before a real provider is wired in, decide
  whether envelopes may go to that provider at all.

## 5. Known gaps (deliberate)

| Gap | Effect | Upgrade path |
|---|---|---|
| Evidence is report context, not source | `get-evidence` reads only `reports/`; `#vuln_app.c:5` yields ±5 lines of the redacted raw report (header + hit row), not the source around line 5 | Excerpt from the run-local `audit-input/` copy, after deciding whether unredacted source may leave the machine |
| Evidence only for lexical hits | Bugs without a rule hit (target-01 `strcpy`) get no excerpt | Add rules, or per-file excerpts from triage |
| Single attempt, no retry | One bad response ends the run at `completed` | Retry loop on `ValueError` from the parser, same run id |
| Raw reply outside the ledger | `llm_raw.txt` is a file, not hashed/recorded in `ledger.json` | Add a `response` role to `submit-improve` if audit needs it |
| Mock only | No real model behaviour tested | Replace `call_llm`; keep the `str -> str` contract |
| One analysis for all findings | Multi-finding targets share one patch | One prompt per finding once the context is per-finding |

## 6. Usage

```bash
python3 -m core.agent_loop <target> [--workspace rea-workspace] [--target-id ID]
```

Run as a module from the repo root. A dry run with the mock writes a real
ledger entry (`test_complete`, MOCK content), so use a scratch `--workspace` to
keep engagement ledgers clean.

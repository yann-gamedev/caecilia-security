# Runtime differential submission

`core.runtime.submit(workspace, target_id, run_id, original_log, patched_log)`
imports two analyst-authored JSON files. It never invokes Docker, a shell, a PoC,
a compiler, an LLM, or a target. No new dependencies.

```sh
python caecilia.py submit-runtime TARGET_ID --run RUN_ID \
  --original-log original.json --patched-log patched.json
```

Wrapper context mode checks the actual mounted `/poc/poc.py` SHA-256 against
context before execution. Target/patch identities still require analyst review;
context cannot independently prove build provenance or patch application.

## Gate and meaning

Submission requires an existing `test_complete` run with successful phases exactly
`dissect`, `analyze`, `improve`, `test`; capped/incomplete scans are refused. Every
read, validation, archive write, and ledger update occurs under `RunLedger`'s
exclusive `.analyze.lock`. Missing runs cannot be created through this API.

**These logs are forgeable by the analyst.** `verified` means only that the
supported differential observation contract was satisfied and the recorded
`run_mode` is exactly `live`. Evidence source is `analyst_runtime_logs`, not
cryptographic attestation, proof of execution, or independent vulnerability
confirmation. Hashes bind claims to recorded bytes; they do not authenticate the
log producer, prove patch application, or prove the patched target was built from
the submitted patch. Phase 1 envelopes/ledger are local mutable trust inputs.

`mock` runs and legacy runs missing `run_mode` always remain `needs_validation`,
even for a matching pair. Unknown modes also cannot verify. Valid logs with no
matching differential, timeout, or infrastructure failure are archived with
`needs_validation`. Malformed, inconsistent, unsupported-oracle, or identity/hash
mismatched logs are rejected without changing the ledger.

## Strict log schema: `caecilia.runtime/1`

Both files must be regular files, not symlinks, junctions, reparse points, or
paths through such links. Each contains 1–65,536 bytes of UTF-8 JSON. Duplicate
keys, non-finite JSON constants, unknown/missing fields, and coercions are
rejected. SHA-256 values are exactly 64 lowercase hexadecimal characters.

Example original log (hashes shown as placeholders; substitute actual digests):

```json
{
  "schema": "caecilia.runtime/1",
  "target_id": "fixture",
  "run_id": "SELECTED_RUN_ID",
  "variant": "original",
  "target_sha256": "ORIGINAL_PHASE_1_SHA256",
  "poc_sha256": "ARCHIVED_TEST_POC_SHA256",
  "patch_sha256": "ARCHIVED_IMPROVE_PATCH_SHA256",
  "test_case_id": "overflow-1",
  "expected": {"signal": "SIGSEGV"},
  "observation": {
    "outcome": "signal",
    "exit_code": null,
    "signal": "SIGSEGV",
    "completed": true
  }
}
```

Patched log uses the same schema, IDs, PoC hash, patch hash, test case, and
`expected`. Set `variant` to `patched`, use a different `target_sha256`, and
record this exact successful observation:

```json
{"outcome": "exit", "exit_code": 0, "signal": null, "completed": true}
```

`test_case_id` is 1–96 ASCII characters matching
`[A-Za-z0-9][A-Za-z0-9_.-]{0,95}`. API target IDs must already match the
repository's `normalize_target_id` result (at most 64 characters, including
internal dots); run IDs match `[A-Za-z0-9][A-Za-z0-9_-]{0,95}`.

### Oracle contract

`expected` contains exactly one key:

- `{"signal": "SIGSEGV"}` or `{"signal": "SIGABRT"}`; or
- `{"exploit_exit_code": N}` where `N` is an integer 1–123, excluding `2`
  (shell usage ambiguity) and `64`–`78` (BSD sysexits/infrastructure ambiguity).
  Wrapper timeout codes `124`–`127`, shell signal encodings, negative signal
  return codes, booleans, floats, and strings cannot be exploit exit oracles.

This is a narrow supported oracle contract, not trust in arbitrary analyst
fields: `confirmed`, `crash_observed`, prose, and other magic verdict flags are
not accepted. The explicit oracle is analyst-declared and must match in both
logs; it is not independently authenticated or shown to have been chosen before
execution. A matching nonzero code alone does not establish exploitability.

### Observation contract

Exactly `outcome`, `exit_code`, `signal`, `completed` are required:

| Outcome | Exit code | Signal | Completed |
|---|---|---|---|
| `exit` | Integer 0–255 | `null` | `true` |
| `signal` | `null` | Name matching `SIG[A-Z0-9]{1,16}` | `true` |
| `timeout` | `null` or integer 0–255 | `null` or signal name | `false` |
| `infrastructure_error` | `null` or integer 0–255 | `null` or signal name | `false` |

No numeric coercion: `true`, `1.0`, `"1"`, NaN, infinity, negative and oversized
exit values are rejected. For signal observations, `completed: true` means
termination was observed, not normal success. Timeout/infrastructure observations
cannot satisfy any exploit oracle. SIGKILL/OOM and encoded `137` exits do not
establish SIGSEGV/SIGABRT. Timeout alone never verifies.

A differential requires original completed signal/exit to match its explicit
oracle and patched observation to be exactly completed, signal-free exit `0`.
A patched crash, nonzero exit, timeout, incomplete result, or mismatched original
oracle never verifies.

## Wrapper-generated logs (optional, no automatic execution)

`sandbox/run_poc.py` accepts `--runtime-context PATH`. Without this option its
existing `caecilia.sandbox-observation/1` output and PoC arguments are unchanged.
With this option, stdout contains only a strict `caecilia.runtime/1` log; captured
PoC output, elapsed time, and verdict fields are omitted. Setup/context failures
still emit the old `runner_error` object and return `125`; that object cannot be
submitted as runtime evidence.

Before any analyst-run sandbox session, prepare and review two JSON metadata
contexts: original and patched. Each contains exactly the log fields above
**except `observation`**. Both use identical archived PoC and archived patch
SHA-256, IDs, `test_case_id`, and explicit `expected`; variant and target digest
differ. Store each context inside its corresponding reviewed `input/` directory.
The wrapper requires an absolute regular-file context path under `/input`, no
symlinks/reparse points, bounded to 64 KiB. It validates schema, fields, basic
identity/digest types, and the supported oracle before starting the PoC. This
validation does not independently rehash the target/patch or authenticate metadata;
submission performs archived identity checks described below.

Example commands for an analyst to run **only after reviewing the generated
sandbox scripts, PoC, contexts, image and isolation controls**:

```sh
# Separate reviewed original and patched input directories/scripts.
sh original/run_sandbox.sh --runtime-context /input/context.json -- [PoC args] > original.json
sh patched/run_sandbox.sh --runtime-context /input/context.json -- [PoC args] > patched.json
```

`[PoC args]` is a placeholder, not literal shell syntax. The wrapper consumes its
option and the following `--`, forwarding remaining arguments unchanged to the
same archived `/poc/poc.py`. Context/target files under `/input` and archived PoC
under `/poc` are read-only mounts; no writable host result mount is introduced.
The host shell redirects stdout to logs. Nonzero wrapper return status is
expected for original crash/explicit-exit observations; do not discard its JSON.
No command here is launched automatically by preparation or submission.

**Wrapper observations describe the PoC process, not a target subprocess.** A
reviewed PoC must faithfully propagate the target's exit or signal (a shell-style
`139` exit is not SIGSEGV), and preserve which process failed. A PoC that crashes
itself, swallows a target crash, or prints a success claim does not establish the
target differential. The wrapper maps numeric process signals to names such as
`SIGSEGV`/`SIGABRT`; `completed` is true only for observed exit/signal termination.
Timeout is incomplete; an output-limit termination maps to incomplete
`infrastructure_error`, never an exploit signal.

The existing host output cap/watchdog and shared PoC/wrapper UID can still cause
truncated, contaminated, or forged output. Incomplete JSON is rejected on
submission, not repaired or treated as verification. Wrapper-generated logs
remain analyst-supplied evidence, not a cryptographically attested execution.

## Identity checks

- Each log must bind the API's exact `target_id` and selected `run_id`.
- Both must bind the actual archived `test.artifacts.poc` and
  `improve.artifacts.patch`. Files are bounded regular files (1 byte–4 MiB);
  actual byte length and SHA-256 must match ledger pointers before comparison
  with log hashes. No current working copy or caller-selected PoC replaces them.
- Original target digest must match exactly one successful, identity-checked
  Phase 1 `triage.json` metric `sha256` in the selected run. Directory engagements
  may contain multiple artifact IDs; a digest ambiguous across artifacts is
  rejected rather than guessed. Target digest is a file identity, not a directory
  digest. Patched digest must differ from original.
- No patched binary/source is imported: patched digest and applied-patch relation
  remain analyst claims. Original target is bound to recorded Phase 1 identity,
  not rehashed from a potentially changed working copy.

Path checks assume a stable local tree, as `contained()` documents; they do not
provide a race-safe OS sandbox against hostile concurrent filesystem mutation.

## Archive, history, return value

Accepted raw bytes are archived unchanged using exclusive creation and `fsync`:

```text
<TARGET>/<RUN_WORKSPACE>/<TARGET>/reports/submissions/runtime-<UUID>/original.json
<TARGET>/<RUN_WORKSPACE>/<TARGET>/reports/submissions/runtime-<UUID>/patched.json
```

Archive is append-only/immutable through this API: a later call creates a fresh
UUID directory, never updates prior logs or entries. This is not OS-enforced
immutability against the filesystem owner. Failed archive/save can leave orphan
evidence; retries never overwrite it.

Returned entry is also appended to `run.runtime_submissions`:

- `submission_id`, `submitted_utc`;
- `verification_status`: `verified` or `needs_validation`;
- `differential_satisfied`: boolean;
- `evidence_source`: `analyst_runtime_logs`; `executed_by_cli`: `false`;
- `test_case_id`, `expected`;
- `original_target_sha256`, `patched_target_sha256`, `poc_sha256`, `patch_sha256`;
- `triage_ref`: Phase 1 path relative to run workspace;
- `artifacts.original` / `artifacts.patched`: each `{ref, size_bytes, sha256}`,
  with `ref` relative to the run's target artifact directory.

`run.verification_status` reflects the latest accepted submission (a later failed
differential can downgrade it); all previous entries remain available. Existing
`phases`, state, finished timestamps, Test verdict and its submitter-assertion
provenance are untouched. Runtime status never rewrites original assertions.

## Synthetic checks

```console
python -B -m unittest tools.test_runtime -v
```

Tests cover valid signal/exit pairs, raw-byte archival and repeat submission,
mock/legacy modes, bad differential, timeout/infrastructure cases, identity and
hash mismatch, archived byte/hash/size checks, strict JSON/number/oracle fields,
size bounds, regular files/link rejection where platform privileges permit,
phase gate, and writer lock. No Docker or target execution is tested or claimed.

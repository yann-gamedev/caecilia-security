# E2E Phase 1–3: dummy Node/Express IDOR fixture

Run: 2026-11-28, Windows, Node.js **v24.15.0** present but `express` **not
installed** (`MODULE_NOT_FOUND`). Authorized local synthetic target:
`rea-workspace/target-02-web-idor/`. Static analysis only; the server was never
started and no dependency was installed.

## Reproduce

The reviewed fixture is tracked at `tools/fixtures/server.js`. It contains
deliberately unsafe code, dummy records (`*.example.test`) and a **dummy** API
key. Never deploy it. Workspace outputs stay git-ignored.

```powershell
New-Item -ItemType Directory -Force rea-workspace/target-02-web-idor/input
Copy-Item tools/fixtures/server.js rea-workspace/target-02-web-idor/input/server.js
python3 -B tools/triage.py rea-workspace/target-02-web-idor/input/server.js --target-id target-02-web-idor
python3 -B tools/static_audit.py rea-workspace/target-02-web-idor/input --target-id target-02-web-idor
```

## Phase 1 — observed handoff

| Observation | Result |
|---|---|
| Input | `server.js`, 62 lines, 1892 bytes, JavaScript text |
| Source SHA-256 | `0f130d4c71411684f56a49182aaa7c748e13067a80c423b71822e966f0b5e8c1` |
| Triage | Exit 0, `ok`, 10 fields, 19 scalar metrics, `truncated=false` |
| Triage strings | 41 unique, 6 `secrets_suspected`, 4 domains, 2 ipv4, 3 error messages |
| Metadata | `metadata_sources: none` — text input, no PE/ELF declarations |
| Static audit | Exit 0, `ok`, 10 fields, 31 scalar metrics, `truncated=false` |
| Secret candidate | 1 `generic-api-key` at `server.js:6`, preview `<redacted>`, confidence 0.2 |
| Source graph | **5 nodes / 6 edges** (`.js` is in source coverage) |
| Compilation / execution | None. `express` absent; no install performed |

Graph nodes are `authorization-call` at `server.js:19` and `:35`, and
`request-input` at `:20`, `:30`, `:48`. Every edge is
`file_level_co_occurrence` with `proven_taint=false` and
`proven_reachability=false`. There is no sink node for `users[req.params.id]`,
so the graph does **not** detect the IDOR: it only records co-occurrence in one
file. Raw `strings.txt` and `static_audit.raw` contain the dummy literal and
stay local. Local analysis: `rea-workspace/target-02-web-idor/reports/analysis.md`.

## Phase 2 — reviewed findings

- **W-001, CWE-639 (IDOR) — confirmed by source review.** `server.js:47-53`
  authenticates the caller through `legacyApiKeyGate` but never compares
  `req.user` with the requested record. `users[req.params.id]` at `:48` is
  returned whole at `:52`, so an authenticated `alice` can read `bob`'s record,
  and integer IDs allow enumeration. The same file proves the omission is local,
  not stylistic: `:39-44` checks `req.user.role !== 'admin'` and `:56-58`
  returns only the caller's own record.
- **W-002, CWE-798 (hardcoded API key) — confirmed by rule + source review.**
  `server.js:6` embeds `API_KEY`; `:31` accepts `'Bearer ' + API_KEY` and
  immediately assigns `req.user = users[3]`, the admin record from `:13`. A
  single static string therefore grants admin identity on `/api/admin/stats`,
  `/api/users/:id` and `/api/me`, with no session and no rotation.

No deployment severity assigned: the key is dummy and was never live, so there
is no credential incident and no rotation action. The rule's `medium` label is
review priority, not measured impact. The `===` comparison of the secret is not
reported as a timing side channel.

`confirmed` here means "confirmed by source review with a deterministic path and
locator", not "exploited against a running service".

## Phase 3 — proposed remediation

Ownership is enforced at the operation that returns the data, not in the UI:

```js
app.get('/api/users/:id', legacyApiKeyGate, (req, res) => {
  const record = users[req.params.id];
  if (!record || record.owner !== req.user.owner) {
    return res.status(404).json({ error: 'not found' });
  }
  return res.json(record);
});
```

`404` avoids turning the endpoint into an existence oracle for IDs. The static
bearer path is removed rather than hardened:

```js
function legacyApiKeyGate(req, res, next) {
  return requireAuth(req, res, next);          // no static bearer path
}
```

Delete the literal at `:6` and the branch at `:31-33`. Automation that genuinely
needs a token should receive a per-caller, minimally scoped token from a secret
store — never an admin identity — compared as a hash, failing closed when
unconfigured. Compatibility cost: existing bearer clients start returning `401`,
which is the intended change and needs a migration step.

Regression plan (not run — `express` unavailable, no install performed): start
the server on `127.0.0.1` in an isolated environment with the dummy data, then
assert anonymous `→ 401`, `alice → /api/users/1 → 200`, `alice → /api/users/2 →
404`, static bearer `→ 401`, admin session `→ /api/admin/stats 200`, user
session `→ 403`.

## Limits

Single file, static only: one runtime request never made, no CORS, rate limiting,
CSRF, datastore injection, dependency or deployment review. All fixture data is
dummy. The lexical graph proves neither taint nor reachability, and the absence
of a node is not evidence of safety.

## Regression check

```powershell
python3 -B -m unittest tools.test_e2e_workflow -v
python3 -B -m unittest discover -s tools -p "test_*.py" -v
```

The web check copies the tracked fixture into a temporary workspace, runs both
CLI adapters, verifies ten-field envelopes, bounded scalar metrics, persisted
reports, redaction of the dummy key, non-empty lexical graph, and the documented
CWE IDs. It never starts the server, installs packages, or executes fixture code.
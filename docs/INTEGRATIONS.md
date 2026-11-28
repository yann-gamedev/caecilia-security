# Brain Expansion: provenance and integration boundaries

Reviewed 2026-11-28. Five repositories were shallow-cloned outside this project,
read as untrusted source, and pinned below. No upstream installers, builds,
scans, samples or exploitation agents were executed. No runtime dependency was
added. Links target reviewed commits, not moving `main` branches.

## Source ledger

| Repository | Reviewed commit | License at this revision | Inspected material |
|---|---|---|---|
| [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon/tree/3760d2f9df9f3afa374a8eb2473adadfbf9ed991) | `3760d2f9df9f3afa374a8eb2473adadfbf9ed991` | AGPL-3.0; commercial terms offered upstream | `README.md` workflow/safety; `apps/worker/prompts/recon.txt`, `pre-recon-code.txt`; `apps/worker/src/collectors/recon-collector.ts` entities/flows/guards; `docs/keygraph-platform.md` source/sink/control discussion (commercial capabilities, not implemented here) |
| [morluto/rea](https://github.com/morluto/rea/tree/76e319b80fe207f05b6558053a8f66264680820d) | `76e319b80fe207f05b6558053a8f66264680820d` | MIT | `README.md`; `docs/reference/supported-targets.md`; `docs/binary-hardening.md`; `docs/pe-imports.md`; managed/Apple package guides; `src/dotnet/ManagedArtifactInspector.ts`, `src/domain/managed/managedPeReader.ts`, `src/resources/ZipArtifactReader.ts`, `src/composition/binaryDiagnostics/peImports.ts` (read-only; no code copied) |
| [Z4nzu/hackingtool](https://github.com/Z4nzu/hackingtool/tree/c3a858990f1f772e5c59f10c51f1a7aeb888ef23) | `c3a858990f1f772e5c59f10c51f1a7aeb888ef23` | MIT for aggregator; bundled/linked tools have separate licenses | `README.md`, `src/hackingtool/cli.py`, `src/hackingtool/tools/` and `src/hackingtool/catalog/` category definitions; precise taxonomy in [ROADMAP.md](ROADMAP.md) |
| [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter/tree/c50d32fe4e6578b7606428023547de654c1c97b9) | `c50d32fe4e6578b7606428023547de654c1c97b9` | Code MIT; documentation/skills CC BY 4.0, per `NOTICE` | `skills/bb-methodology/SKILL.md`; `skills/triage-validation/SKILL.md`; `skills/exploit-completion/SKILL.md`; `NOTICE` |
| [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill/tree/c1c8a8c1471069fb0e188eeaff69b8e8db6564a8) | `c1c8a8c1471069fb0e188eeaff69b8e8db6564a8` | MIT | `skills/security-audit/SKILL.md`, `RECONNAISSANCE.md`, `HUNTING.md`, `VALIDATION-AND-REPORTING.md` |

License review here identifies upstream terms, not legal advice. These changes
use original implementations and attributed methodology summaries, not vendored
source, schemas, prompt text or installer scripts. In particular, Shannon's
AGPL implementation is not copied or linked into this MIT project. Consult each
upstream license again before any future code reuse or distribution.

Methodology summaries of Claude-BugHunter are adapted from work by Sachin Sharma
(2026), under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Changes:
condensed into an envelope-first review protocol, removed active attack recipes,
and retained caecilia's phase gates and non-destructive validation policy. Source
credit and license apply to that adapted content; this does not relicense its
upstream material as MIT or imply endorsement. The remaining project code stays
under the root MIT license.

## What was integrated

### REA: choose a provider from artifact facts

REA separates static metadata, provider-backed deep analysis and requested
runtime observations. Its supported-target table includes PE/.NET, JavaScript /
Electron, mobile, archives and firmware, not only ELF. Caecilia adopts bounded,
passive format inspection and explicit provider handoffs. Header facts retain
locators and limitations; unsupported features are gaps, never invented output.

`triage.py` extends metadata beyond ELF; `.agents/SKILL.md` routes richer native,
managed and packaged artifacts to already-installed providers. Inventory is not
extraction, package identity is not signature validity, and a CLR directory is
not decoded CIL. REA MCP/CLI remains optional, not embedded or auto-installed.

### Cloudflare + Shannon: boundaries before verdicts

Cloudflare maps principals, resources, entry surfaces, transformations, controls
and sinks; tracks coverage by surface/boundary/subsystem/attack class; separates
confirmed, rejected and needs-validation results; and requires fresh verification.
Shannon maps entities, trust zones, flows and guards, reconciles overlapping
candidate streams, and attaches structured evidence to findings. Its separate
Pro/Enterprise documentation describes persistent code-property graphs and
interprocedural taint analysis; those are commercial capability descriptions,
not a graph engine recovered from this open-source snapshot.

Caecilia uses these concepts for its own bounded source-signal graph and
remediation review hints in `static_audit.py`. This is lexical navigation:
file-level co-occurrence is explicitly NOT proven data flow, call reachability
or a security boundary violation. Controls require source review, including
order, ownership and deployment assumptions. Findings remain unconfirmed until
reviewed. Artifacts and graph limits are discoverable through envelope counters
and pointers; no graph dump is put in stdout.

Improve consumes candidate-specific invariant and regression-test guidance;
it does not auto-apply patches. Human/agent review records the narrowest trusted
decision point and proves the fix preserves legitimate behavior.

**Not adopted:** Shannon's live exploitation/automatic mutation and discard-all-
unexploited policy. Caecilia keeps blocked source-grounded hypotheses visible as
`needs_validation`; it never pretends missing proof means a target is safe.
Cloudflare's full orchestration/schema-validation pipeline is not implemented;
coverage ledgers and independent reviewers are procedural requirements here.

### Claude-BugHunter: falsifiable, focused hunting

Adopted: engagement context, feature-focused versus class-focused review,
source-grounded comparison of sibling paths and lifecycle states, explicit
expected/observed results, honest unknowns and impact-aware reporting. The agent
records concise evidence and disproof conditions, not hidden reasoning traces.

The four REA phase gates still govern advancement. A new surface can send work
back to Dissect; a suggestive regex, naming anomaly or response code cannot
bypass evidence gates. Upstream payload catalogs, bypass recipes, credential
attacks, availability tests and active escalation loops are not imported.

### Hackingtool: catalog, not installer

Hackingtool is a menu/installer aggregator, not a normalized analysis backend.
Its taxonomy informs [ROADMAP.md](ROADMAP.md), with precise native categories and
explicit supplementary tools where the catalog has no matching category. No
installer, update routine, module import, exploitation, phishing or malware
function is integrated. Each future wrapper must independently enforce scope,
read-only behavior, dependency discovery, time/output limits and the same
`BaseSecurityTool` contract.

## Compatibility and validation

- Stdlib-only Python remains; no target-controlled execution or network access
  is added to triage/static audit.
- DESIGN §4 still owns ten envelope fields and five finding fields. Detailed
  metadata, graph and remediation records are auxiliary artifacts, not nested
  metrics or new top-level envelope fields.
- Envelope status remains `ok | partial | error`; review/coverage states are
  stored separately in the manual analysis ledger.
- Run `python3 -m unittest discover -s tools -p "test_*.py"` for parser and graph
  regression checks. Fixtures are generated locally, not downloaded executables.
- No claim of complete code coverage, real taint analysis, signature verification,
  provider installation or OS sandbox enforcement. Local Dissect/Analyze orchestration,
  run ledgers and bounded drill-down now ship in `caecilia.py`/`core/`; this is not
  adoption of upstream autonomous exploitation pipelines.

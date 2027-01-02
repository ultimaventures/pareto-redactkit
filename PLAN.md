# Plan — next steps and open decisions

This file is the project's public plan. The status dashboard is generated
from it (plus the commit log and `adr/`), so keep it current **in the same
commit as the work itself**:

- A step is `- [ ] ns-N · text` while open, `- [x] ns-N · text` when done.
- A blocked step carries an indented `blocked-by: ns-X` (or `dec-N`) line.
- Citing a step ID in a commit subject — `feat: mount smoke test (ns-4)` —
  makes the dashboard count the step as done, no separate update needed.
- New steps get the next free `ns-N` ID. IDs are never reused.

## Next steps

- [x] ns-1 · v0 deterministic floor: recognizers, near-miss flags, deny-list, egress lint, seeded selftest
- [ ] ns-2 · Human-recipient profile: mask-all-but-last-four output
- [ ] ns-3 · NER flag-only second detector (GLiNER) into entity review
- [ ] ns-4 · Editable entity-list review with persisted corrections
- [ ] ns-5 · v0.2 PDF ingestion on a Docling-class engine (PDF refused fail-closed in v0.1; hand-rolled extractor removed 2027-01-02 after fragment-reconstruction leaks): layout + OCR extract-only-recognized-text with digit sweep
- [ ] ns-6 · v0.2 simplification (gated on the seeded selftest corpus): move selftest to `tests/`; normalize-then-match recognizers; single-source schema policy; egress-lint de-duplication (one collect path); header token-set classifier with value-checking of kept cells; optional openpyxl fidelity behind the stdlib floor

## Open decisions

Tracked here until decided; a decision lands as an ADR in `adr/` and is
removed from this list in the same commit.

- [ ] dec-1 · Destination tier defaults for subscription (non-ZDR) endpoints

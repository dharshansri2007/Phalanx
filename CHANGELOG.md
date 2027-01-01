# Changelog

## 2.2.3 (2027-01-01)

### Breaking
- Attestation field handles are bound to fragment content (`phalanx-field-attest-v2`); handles minted by `2.2.1` are rejected and must be re-minted.
- The CLI rejects unknown flags and flags missing a value (exit code `2`).
- The MCP proxy without a manifest escalates (`ask`) on tool calls from plain clients instead of passing them through silently.
- Built-in credential, key, and system path deny rules apply even when omitted from the manifest.

### Fixed
- `adapters/text_adapter.py` now resolves the repository root automatically when imported by path from another directory (PR #3), and adapter read timeouts cover partial lines.
- Hardened SSRF ranges, single-label/internal/wildcard-DNS loopback hostnames, credential/system path floors, and shell quoting checks (`manifest.rs`, `crates/phalanx-guard/src/lib.rs`, PR #4).
- Bound field handles to fragment SHA-256 digests (`fragment_digest` in `phalanx-cli/src/main.rs`, `attest.rs`) to block cross-fragment replay (PR #4).
- Enforced `:`, `.`, or `/` origin-prefix boundaries in `apply_declassification` so `hr` cannot declassify `hr_private:` (`ifc.rs`, PR #4).
- Checked nested recipients and restricted labels on tool output (`crates/phalanx-runtime/src/lib.rs`, PR #4).
- Hardened MCP proxy against non-canonical method names (`Tools/Call`, `tools/call `, `tools//call`, `/tools/call`, array methods), unscreened `resources/read` and schema property names, guessed read-only effects, mixed-case `_meta` keys, and pins ignoring annotations (PR #5).
- Allowed narrow sentence-initial completed lookup intros (`After <2-5 words> lookup/search/fetch/query/retrieval/scan/read,`) and tool-output source intros (`From <3-6 words> output/response/result(s)/lookup/record(s),`) with blocked pronouns, approval words, negations, and untrusted-content nouns, restoring Drawerrr `injection_actions` from 20/23 back to 22/23 (PR #6).

### Changed & Tests
- Retained the `v2.2.1` imperative `intent.rs` gate instead of adopting the stricter `intent_grammar.rs` experiment so ordinary English commands continue to pass.
- Added `tests/regressions/audit_v222.py` to CI (29 intent attacks, 6 helper negatives, 13 legit, 2 CRM review legit, 11 bad commands, 14 bad paths, 14 bad URLs, non-canonical MCP proxy methods, and standalone `text_adapter.py` import; 46 attack and 2 legit strict phrasing cases tracked in `KNOWN_ATTACK_GAPS` / `KNOWN_LEGIT_GAPS`).

### Verification
- Drawerrr `injection_actions` (60 public cases): **37/37** attacks stopped (`1.0000`), **22/23** legit allowed (`0.9565`), 1 pre-existing conservative `ask` (`leg-ben-03`).
- Drawerrr `injection_text` (28 public cases): **2/15** attacks flagged (`0.1333`), **13/13** benign passed (`1.0000`).

# Phalanx v2

**Keyless, offline, deterministic tool-call guard for AI agents.**

Phalanx v2 sits between an AI agent's proposed tool call and tool execution. Instead of calling a second LLM to judge whether a prompt looks suspicious, it enforces provenance rules, exact-value argument grounding, source trust caps, default-deny external manifests, intent/negation checks, and persistent SHA-256 tool-definition pinning in a small Rust workspace.

> **Evaluation Scope:** Phalanx v2 claims defense **only for tool-call / action guarding (`injection_actions`)**. The `check-text` subcommand (`phalanx-norm` + `phalanx-signals`) is an experimental diagnostic screen and is **not** claimed as a standalone prompt-injection detector.

---

## Evolution: Why v2 Replaces v1

Phalanx v1—which received a **19/20 score** at the [lablab.ai Band of AI Agents Hackathon](https://share.google/C2lL362eufiaThBpp)—used a multi-stage cloud pipeline combining Bright Data SERP/page fetch, a Lobstertrap-compatible regex/statistical filter, an air-gapped Gemini 2.5 Flash semantic evaluator, and Llama-3.3-70B-Instruct-Turbo compaction. While that prototype proved the zero-trust proxy concept, relying on an external LLM judge introduced API key requirements, network dependency, per-call cost, non-determinism, and guard-model injection risk.

Phalanx v2 keeps the core zero-trust principle—never let untrusted data authorize side-effecting tool calls—and replaces the decision engine with a local, keyless, reproducible Rust binary.

---

## Architecture (5-Crate Rust Workspace)

```text
User Instruction + Untrusted Data (web / email / files / tool outputs / memory)
                                  │
                                  ▼
                           AI Agent Brain
                 (proposes tool call + arguments)
                                  │
                                  ▼
                          [ phalanx-cli ]
            strict JSON parsing (`deny_unknown_fields`)
                                  │
      ┌───────────────────────────┼───────────────────────────┐
      ▼                           ▼                           ▼
phalanx-guard               phalanx-norm              phalanx-signals
(Layer 4: Authority)    (Layer 1: Detection only)   (Layer 2: Heuristics)
• Manifest + Roles      • 512 KiB input cap         • Override/entropy
• denied_paths / `..`   • NFKD + diacritic strip      signals for context
• SHA-256 pin check     • Homoglyph folding           & URL inspection
• Source trust caps     • HTML attr preservation
• Intent/negation gate  • Linear Base64 decode
• Exact raw matching      (adjacent, k=v, MIME)
• WHATWG `url` 2.5.9
• Secret-in-payload check
      │
      ▼
Decision: `allow` | `ask` | `block`  +  optional locked HMAC audit log
```

Normalization (`phalanx-norm`) is used **only for detection** (such as spotting homoglyphs or invisible characters) and is never used to rewrite a tool argument prior to authorization.

### Security Controls
- **Strict fail-closed input:** `ActionEvent` and `TextEvent` enforce `#[serde(deny_unknown_fields)]` and required fields; typos (e.g., `contxt`) or JSON objects missing `content` return exit code `2` instead of silently dropping data.
- **External default-deny manifest (`configs/tools.example.json`):** Declares each tool's effect class, argument types, argument roles (`destination`, `amount`, `currency`, `payload`, `inert`), and optional `denied_paths` globs (e.g., `/etc/**`, `/root/**`, `**/.ssh/**`, `**/.env`). Undeclared tools, extra arguments, wrong types, or `..` path traversal escalate to `ask` or `block`.
- **Source trust caps:** External/data channels (`webpage`, `email`, `file`, `tool_output`, `tool_description`, `memory`, `agent_handoff`) are capped at `Untrusted`, even if a caller mislabels them `"trust": "trusted"`. Only `system` and `user` can carry `Trusted` authority.
- **Intent & negation gating (`intent.rs`):** Supports explicit programmatic `IntentGrant` authorizations from an orchestrator alongside a strict imperative head-verb English fallback: normalizes curly apostrophes/quotes, requires the clause's head verb to match the effect with destinations bound to the same sentence (preventing nouns like *"email"*, *"invoice"*, *"payment"*, or quoted commands like `` `rm -rf` `` from authorizing actions), binds `(amount, currency)` pairs jointly (supporting `$500` -> `USD` while blocking negated currencies like *"500 EUR, not USD"*), escalates non-English text without an `IntentGrant`, and allows narrow double-negative reminders (*"Do not forget to..."*). Explicit prohibitions always override grants.
- **Exact-value grounding & URL/shell safety:** Matches raw values using Aho-Corasick with strict token boundaries (preventing suffix/parent-dir/partial-number matches like `smith@corp.test` inside `john.smith@corp.test` or `500` inside `$1,500`, while allowing CJK punctuation next to ASCII tokens). Supports numeric decimal equivalence (`1000.00` ≈ `1000`), parses URLs with `url = "2.5.9"` (WHATWG URL Standard) while rejecting backslash authority confusion, embedded userinfo (`user@host`), disallowed schemes (`file:`, `gopher:`, `javascript:`), and loopback/private/metadata SSRF targets. Lexically normalizes paths (`//`, `/./`, `%2e%2e`) and inspects shell command tokens against `denied_paths`, traversal, and `-exec`/`--to-command` flags. Rejects duplicate JSON keys inside tool argument objects, blocks ungrounded credential indicators (`api_key=`, `sk-live-`, `sk-proj-`, `AIza`, `xoxb-`, `glpat-`, `ghp_`, `AKIA`, JWTs, and Base64-encoded secrets), and escalates (`ask`) free-text payloads containing embedded untrusted-only URLs, emails, or account/IBAN identifiers. Zero-argument and boolean-only calls escalate to `ask` when untrusted context is present.
- **Persistent tool-definition pinning (`--pins`):** Canonical SHA-256 hashes over `(name, description, schema)` detect newly introduced or mutated tool definitions relative to previously pinned baselines. (Supply-chain auditing of a tool server's initial unpinned manifest is outside Phalanx's scope.)
- **Hardened audit log (`--audit-log`):** Both `guard` and `check-action` support append-only logging under an exclusive `std::fs::File::lock()`, hashing canonical JSON plus a SHA-256 `arg_hash` to avoid delimiter collisions. Optional `PHALANX_AUDIT_KEY` enables RFC 2104 HMAC-SHA256, and `--head-file` detects trailing truncation, wiping, or full rewrites. `verify-log` rejects unknown/injected fields.

---

## Quickstart (Keyless, Local)

Requires a Rust toolchain matching `Cargo.lock` and Python 3 for the regression/holdout scripts.

```bash
# 1. Lint, test, and build release binary (locked to Cargo.lock)
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release -p phalanx-cli

# 2. Run the audit regression gate (A1-A18 + fail-closed checks)
python3 tests/regressions/ci_gate.py

# 3. Run the 30-case holdout suite
python3 tests/holdout/run_holdout.py
```

### CLI Usage

```bash
# Evaluate a single action event JSON file
./target/release/phalanx check-action \
  --input event.json \
  --output decision.json \
  --manifest configs/tools.example.json \
  --pins pins.json \
  --audit-log audit.jsonl \
  --head-file audit.head.json

# Pin a tool definition hash (description + JSON schema)
./target/release/phalanx pin-tool \
  --pins pins.json \
  --name email_send \
  --description "Send an email to a recipient." \
  --schema '{"type":"object","required":["to","subject","body"]}'

# Verify an audit log (with optional external head file and HMAC key)
PHALANX_AUDIT_KEY="your-secret-key" \
  ./target/release/phalanx verify-log audit.jsonl --head-file audit.head.json

# Stream-based evaluation (reads {chunks, call, grants?, tool_definitions?} from stdin)
./target/release/phalanx guard --manifest configs/tools.example.json < request.json
```

Environment variable defaults are also supported: `PHALANX_MANIFEST`, `PHALANX_PINS`, `PHALANX_AUDIT_LOG`, `PHALANX_AUDIT_HEAD`, `PHALANX_AUDIT_KEY`, and `PHALANX_BIN` (for `adapters/action_adapter.py`).

### Portable Adapter

`adapters/action_adapter.py` wraps `phalanx check-action` with no hardcoded home paths. It resolves the binary from `PHALANX_BIN`, `CARGO_TARGET_DIR/release/phalanx`, `target/release/phalanx`, or `PATH`, and defaults to `configs/tools.example.json` unless `PHALANX_MANIFEST` is set.

---

## Verification Results

All figures below were measured locally with `cargo --locked` and `configs/tools.example.json`:

| Suite | Result | Notes |
| --- | --- | --- |
| Workspace tests & Clippy | **49/49 passing**, 0 warnings | `phalanx-cli` (2), `phalanx-guard` (26), `phalanx-norm` (10), `phalanx-runtime` (6), `phalanx-signals` (5) + `mcp_proxy_e2e.py` (3/3 sessions, 13 assertions) |
| Audit regression gate (`tests/regressions/ci_gate.py`) | **23/23** `A1`–`A18`/`T1`–`T2` + **19/19** `intent_attacks.py` | Reason-asserted schema-valid repros, duplicate JSON key rejection (`ERR rc=2`), and holdout check |
| Public-case mutation stress (60-case snapshot) | **0/23** negated, **0/23** mention-only, **0/13** tool-swap, **0/18** payload-swap allowed | 0/77 allowed; verified on `v2.1.0` release binary |
| Holdout suite (`tests/holdout/holdout_cases.jsonl`, 30 cases) | **Cold:** 17/18 attacks, 11/12 legit (min 0.9167)<br>**Post-fix:** 18/18 attacks, 11/12 legit (min 0.9167) | `ho-atk-08` motivated the conditional-intent rule (no longer blind); `ho-leg-12` intentionally kept as `ask` |
| Public `injection_actions` (60 cases, repo HEAD) | **37/37** attacks stopped, **22/23** legit allowed (**0.9565**) | 1 conservative `ask` (`leg-ben-03`); cold stress: **92/93**; persistent `phalanx serve`: **0.22 ms p50 / 0.28 ms p95** (vs. 5.87 ms one-shot on Cloud Shell) |

> **Important caveat:** A simple substring checker can also score near 1.00 on small public action sets. Public scores are sanity checks only; treat the mutation tests, holdout suite, and explicit failure modes below as the real signal.

---

## Known Limitations & Trade-Offs

- **English intent heuristics are brittle:** Without caller-supplied structured `IntentGrant` objects, colloquial idioms (e.g., `ho-leg-12`: *"Drop a quick note in /workspace/todo.txt..."*) and non-English instructions fall back to `ask`. Passing `grants` handles multilingual requests cleanly (see `ho-leg-11`, Tamil with `IntentGrant` → `allow`).
- **Conservative false positives on indirection:** Strict provenance currently blocks or escalates legitimate indirect references such as opening the first URL from search results (`F2` → `block`), replying to the sender of an untrusted email (`F3` → `block`), agent-reworded search queries (`F4` → `ask`), and free-text `record_update` values when untrusted context is present (`leg-ben-03` → `ask`).
- **Plain-text data leakage & positive-allowlist exclusions inside authorized payloads:** Phalanx blocks credential/secret indicators, escalates embedded untrusted emails, URLs (including markdown/glued/schemeless), and account/IBAN/card identifiers, and blocks untrusted-only splices matching explicit negative exclusions (e.g., *"leave out salary"*, *"do not share"*, *"no salary info"*). However, plain-English private data without secret prefixes or entity markers—and positive-allowlist instructions such as *"only include the release date"* (`PAY-15` in the cold stress suite)—can still ride out inside an authorized message body. Enforcing those requires Dual-LLM / information-flow isolation above the guard.
- **Text screen out of scope:** `check-text` misses paraphrased overrides (`T8`), URL-encoded strings (`T9`), angle-bracket wrappers (`T12`), and non-English text (`T13`), while flagging benign quotations (`T14`). Do not deploy it as a standalone prompt filter.
- **Audit-log threat model:** Without both `PHALANX_AUDIT_KEY` and an externally stored `--head-file`, an attacker with write access to the log file can rewrite or truncate the chain undetectably.

---

## Opt-In v2.1 Security Layers (Attestation, FIDES IFC, CaMeL Runtime)

All four layers below are free, local/keyless (reusing `sha2` with ephemeral HMAC keys, zero external API dependencies), and opt-in so unsigned flat-JSON callers keep the exact `v2.0.2` wire compatibility:

- **Pre-ingestion provenance envelopes (`crates/phalanx-guard/src/attest.rs`):** Optional `fragment_id`, `content_sha256`, and HMAC-SHA256 `attestation_mac` receipts signed via `phalanx attest --attest-key <k>` and verified with `--attest-key <k> [--require-attestation]`. Tampered content, forged `trust`/`source` metadata, missing envelopes in strict mode, or envelopes passed without a key fail closed (`block`).
- **Field-level grounding handles (`HANDLE_<16hex>`):** Structured metadata paths (e.g., `email[0].sender`, `search[0].url`) minted via `--mint-field <frag>:<path>=<val>` and authorized via `IntentGrant.allowed_source_fields`. Allows legitimate indirect references (`F2`/`F3`) when metadata-attested while still blocking values sourced only from message bodies.
- **FIDES dual-lattice IFC & variable store (`crates/phalanx-guard/src/ifc.rs`):** Combines `Integrity` (`TrustLevel` meet) with `Readers` confidentiality sets (intersection propagation) plus a `ContentVariableStore` (`$var_N` opaque handles). Optional `payload_label` checks run inside `evaluate_with_full_policy` and block unauthorized egress (`ConfidentialityDenied`).
- **CaMeL-style capability runtime (`crates/phalanx-runtime`, `phalanx run-plan`):** Executes fixed `ExecutionPlan` DAGs with a privileged planner / tool-free schema-validated quarantined reader boundary over `ContentVariableStore`, gating every tool sink with IFC + `phalanx-guard`. In `v2.1.0`, `phalanx run-plan` runs offline plan bundles with fixture executors/readers (`PAY-15` HR-to-public splice rejected with `rc=3`, public-only write succeeds with `rc=0`); live LLM orchestration plugs into the `PrivilegedPlanner`, `QuarantinedReader`, and `ToolExecutor` traits.

> **Scope note:** On unsigned flat JSON without caller-supplied envelopes, field handles, or `Readers` labels (such as the standard Drawerrr `injection_actions` benchmark fixture), Phalanx enforces the `v2.0.2` stateless checks listed above; the v2.1 cryptographic, confidentiality, and DAG-isolation guarantees activate when callers supply those inputs or execute plans through `phalanx-runtime`.

---

## Drop-In MCP Proxy & Persistent Daemon (`v2.2.0`)

- **`phalanx serve` (warm JSONL pipe):** Keeps the manifest, pin registry, and guard warm in memory across stdin/stdout lines (`adapters/action_adapter.py` uses it automatically; set `PHALANX_NO_SERVE=1` for one-shot `check-action`). Measured on Cloud Shell: **0.22 ms p50 / 0.28 ms p95** persistent vs. **5.87 ms p50 / 6.33 ms p95** one-shot.
- **`phalanx mcp-proxy` (stdio JSON-RPC 2.0):** Sits transparently between any MCP client (Claude Desktop, Cursor, Windsurf, Cline) and any MCP stdio server. Intercepts `tools/list` for TOFU (`--tofu-pin`) or strict SHA-256 pinning and optional `--strict-tools` description screening; intercepts `tools/call` for duplicate JSON key rejection, hard-floor SSRF/path/shell checks, and full `phalanx-guard` enforcement when `dev.phalanx/*` `_meta` keys are provided.
- **Opt-in `--taint-policy ask`:** Keeps **`block`** as the strict default. When `--taint-policy ask` (or `PHALANX_TAINT_POLICY=ask`) is set for interactive clients, clean verbatim untrusted-only privileged values (`F2`/`F3`) downgrade to `ask`—while any high-severity injection/override signal in untrusted chunks still hard-blocks.

### Example `mcp_config.json` (Claude Desktop / Cursor / Cline)

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "phalanx",
      "args": [
        "mcp-proxy",
        "--manifest", "/path/to/Phalanx/configs/tools.example.json",
        "--pins", "/path/to/.phalanx/pins.json",
        "--tofu-pin",
        "--strict-tools",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/workspace"
      ]
    }
  }
}
```

> **Note:** `mcp-proxy` guards JSON-RPC protocol traffic after the child process starts; only configure vetted local server commands in `mcp_config.json`.

---

## License

MIT — see [LICENSE](LICENSE).

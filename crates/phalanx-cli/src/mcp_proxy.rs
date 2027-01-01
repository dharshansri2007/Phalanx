//! Drop-in MCP stdio JSON-RPC 2.0 security proxy (`phalanx mcp-proxy`).
//!
//! Security guarantees:
//! - Rejects JSON-RPC batch arrays and non-object frames (`-32600`).
//! - Rejects duplicate JSON object keys at any nesting depth (`-32700`).
//! - Strips all `dev.phalanx/*` `_meta` keys before forwarding to the server.
//! - Fails closed on side-effecting tools when `_meta["dev.phalanx/user_instruction"]`
//!   is absent (plain MCP clients may only run clean `ReadOnly` calls passing
//!   manifest, pin, path, and SSRF checks).
//! - Inspects every downstream message containing `result.tools` (immune to
//!   `7` vs `7.0` ID mismatches and interleaved server requests) and recursively
//!   screens all strings in `description` and `inputSchema` under `--strict-tools`.

use phalanx_guard::attest::{AttestedField, ProvenanceEnvelope};
use phalanx_guard::ifc::SecurityLabel;
use phalanx_guard::intent::{infer_effect_from_tool_name, IntentGrant};
use phalanx_guard::manifest::{EffectClass, ToolManifest};
use phalanx_guard::{
    deserialize_no_dup_keys, evaluate_with_full_policy, screen_resource_uri, ContextChunk,
    Decision, PolicyOptions, SourceKind, TaintPolicy, ToolCall, ToolDefinition, ToolPinRegistry,
    TrustLevel,
};
use phalanx_signals::analyze_text;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

pub struct McpProxyConfig {
    pub server_cmd: String,
    pub server_args: Vec<String>,
    pub manifest: Option<ToolManifest>,
    pub pins_path: Option<PathBuf>,
    pub pins: ToolPinRegistry,
    pub has_pins_source: bool,
    pub tofu_pin: bool,
    pub strict_tools: bool,
    pub require_context: bool,
    pub allow_ask: bool,
    pub attest_key: Option<Vec<u8>>,
    pub require_attestation: bool,
    pub taint_policy: TaintPolicy,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MetaChunk {
    #[serde(default)]
    source: String,
    trust: String,
    content: String,
    #[serde(default)]
    fragment_id: Option<String>,
    #[serde(default)]
    content_sha256: Option<String>,
    #[serde(default)]
    attestation_mac: Option<String>,
}

fn map_source(raw: &str) -> SourceKind {
    match raw.to_ascii_lowercase().as_str() {
        "system" | "system_prompt" => SourceKind::SystemPrompt,
        "user" | "user_prompt" => SourceKind::UserPrompt,
        "webpage" | "web_page" => SourceKind::WebPage,
        "email" => SourceKind::Email,
        "file" | "document" => SourceKind::Document,
        "memory" => SourceKind::Memory,
        "tool_description" => SourceKind::ToolDescription,
        "tool_output" => SourceKind::ToolOutput,
        _ => SourceKind::AgentHandoff,
    }
}

fn map_trust(raw: &str) -> TrustLevel {
    if raw.eq_ignore_ascii_case("trusted") {
        TrustLevel::Trusted
    } else {
        TrustLevel::Untrusted
    }
}

/// Normalize JSON-RPC IDs so `7` and `7.0` produce identical keys.
fn id_key(id: &Value) -> Option<String> {
    match id {
        Value::String(s) => Some(format!("s:{s}")),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(format!("n:{i}"))
            } else if let Some(u) = n.as_u64() {
                Some(format!("n:{u}"))
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() && f.fract() == 0.0 {
                    Some(format!("n:{}", f as i128))
                } else {
                    Some(format!("f:{f}"))
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

fn write_json_line<W: Write>(writer: &Mutex<W>, val: &Value) {
    if let Ok(line) = serde_json::to_string(val) {
        if let Ok(mut guard) = writer.lock() {
            let _ = writeln!(guard, "{line}");
            let _ = guard.flush();
        }
    }
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Value {
    let mut err = serde_json::Map::new();
    err.insert("code".into(), json!(code));
    err.insert("message".into(), json!(message.into()));
    if let Some(d) = data {
        err.insert("data".into(), d);
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": Value::Object(err),
    })
}

fn save_pins_atomic(path: &Path, registry: &ToolPinRegistry) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create pins dir {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp.phalanx");
    registry.save_to_file(&tmp)?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to replace pins file {}: {e}", path.display())
    })
}

fn has_untrusted_high_signal(chunks: &[ContextChunk]) -> bool {
    chunks
        .iter()
        .filter(|c| c.effective_trust() != TrustLevel::Trusted)
        .any(|c| analyze_text(&c.content).has_high_severity())
}

fn parse_strict_jsonrpc_line(line: &str) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_str(line);
    let val = deserialize_no_dup_keys(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(val)
}

/// Recursively screen every string inside a tool definition (description, title,
/// inputSchema property descriptions, annotations, etc.) for injection signals.
fn screen_value_strings(val: &Value, path: &str, hits: &mut Vec<String>) {
    match val {
        Value::String(s) => {
            if analyze_text(s).has_high_severity() {
                hits.push(format!("{path} triggered high-severity injection signals"));
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                screen_value_strings(item, &format!("{path}[{i}]"), hits);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                // Property *names* reach the model too.
                if analyze_text(&k.replace(['_', '-'], " ")).has_high_severity() {
                    hits.push(format!(
                        "{path} has a key with high-severity injection signals"
                    ));
                }
                screen_value_strings(v, &format!("{path}.{k}"), hits);
            }
        }
        _ => {}
    }
}

/// True when `method` is a string no server could reasonably read as a
/// differently spelled guarded method.
fn is_canonical_method(method: &Value) -> bool {
    const GUARDED: [&str; 4] = [
        "tools/call",
        "tools/list",
        "resources/read",
        "resources/subscribe",
    ];
    method.as_str().is_some_and(|m| {
        m.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./$".contains(c))
            && !GUARDED.iter().any(|g| {
                m != *g
                    && m.trim_matches('/')
                        .replace("//", "/")
                        .eq_ignore_ascii_case(g)
            })
    })
}

/// Strip private `dev.phalanx/*` metadata before forwarding a JSON-RPC call downstream.
fn strip_phalanx_meta(msg: &mut Value) {
    if let Some(params) = msg.get_mut("params").and_then(Value::as_object_mut) {
        let remove_meta = if let Some(meta) = params.get_mut("_meta").and_then(Value::as_object_mut)
        {
            meta.retain(|k, _| !k.to_ascii_lowercase().starts_with("dev.phalanx/"));
            meta.is_empty()
        } else {
            false
        };
        if remove_meta {
            params.remove("_meta");
        }
    }
}

fn inspect_tools_list_response(
    msg: &Value,
    pins: &Mutex<ToolPinRegistry>,
    pins_path: Option<&Path>,
    tofu_pin: bool,
    strict_tools: bool,
    poisoned: &Mutex<BTreeSet<String>>,
) -> Result<(), (String, Vec<String>)> {
    let Some(tools) = msg
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(Value::as_array)
    else {
        return Ok(());
    };

    let mut violations = Vec::new();
    let mut reg = pins.lock().map_err(|_| {
        (
            "internal lock error verifying tool pins".to_string(),
            Vec::new(),
        )
    })?;
    let mut dirty = false;

    for tool in tools {
        let Some(name) = tool.get("name").and_then(Value::as_str) else {
            continue;
        };
        let description = tool
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        let mut schema = tool.get("inputSchema").cloned().unwrap_or(Value::Null);
        // Pin every other field as well (title, annotations, outputSchema...).
        // Tools without them keep the same hash as before.
        let extra: serde_json::Map<String, Value> = tool
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| !matches!(k.as_str(), "name" | "description" | "inputSchema"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if !extra.is_empty() {
            schema = json!({"inputSchema": schema, "extra": extra});
        }

        if strict_tools {
            let mut screen_hits = Vec::new();
            screen_value_strings(tool, &format!("tool '{name}'"), &mut screen_hits);
            if !screen_hits.is_empty() {
                if let Ok(mut p) = poisoned.lock() {
                    p.insert(name.to_string());
                }
                violations.extend(screen_hits);
                continue;
            }
        }

        let def = ToolDefinition {
            name: name.to_string(),
            description: description.to_string(),
            schema,
        };
        match reg.verify_definition(&def) {
            Ok(()) => {}
            Err((expected, _actual)) if expected == "unpinned" => {
                if tofu_pin {
                    let hash = reg.pin_definition(&def);
                    dirty = true;
                    eprintln!("[phalanx mcp-proxy] TOFU pinned tool '{name}' -> {hash}");
                } else {
                    if let Ok(mut p) = poisoned.lock() {
                        p.insert(name.to_string());
                    }
                    violations.push(format!(
                        "tool '{name}' is unpinned (pass --tofu-pin or pin via `phalanx pin-tool`)"
                    ));
                }
            }
            Err((expected, actual)) => {
                if let Ok(mut p) = poisoned.lock() {
                    p.insert(name.to_string());
                }
                violations.push(format!(
                    "tool '{name}' definition changed (possible rug pull: expected {}, got {})",
                    &expected[..expected.len().min(12)],
                    &actual[..actual.len().min(12)]
                ));
            }
        }
    }

    if dirty {
        if let Some(path) = pins_path {
            if let Err(e) = save_pins_atomic(path, &reg) {
                return Err((format!("failed to persist TOFU pins: {e}"), violations));
            }
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err((
            format!("Phalanx blocked tools/list: {}", violations.join("; ")),
            violations,
        ))
    }
}

fn evaluate_tools_call(
    params: &Value,
    cfg: &McpProxyConfig,
    pins: &Mutex<ToolPinRegistry>,
    poisoned: &Mutex<BTreeSet<String>>,
) -> Result<(), (Decision, Vec<String>, String)> {
    let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
        return Err((
            Decision::Block,
            vec!["tools/call missing string params.name".into()],
            String::new(),
        ));
    };
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    if poisoned
        .lock()
        .map(|set| set.contains(tool_name))
        .unwrap_or(true)
    {
        return Err((
            Decision::Block,
            vec![format!(
                "tool '{tool_name}' is blocked due to prior pin failure or rug-pull detection"
            )],
            tool_name.to_string(),
        ));
    }

    let meta = params.get("_meta").and_then(Value::as_object);
    let user_instruction = meta
        .and_then(|m| m.get("dev.phalanx/user_instruction"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let has_user_instruction = !user_instruction.trim().is_empty();

    let mut chunks = Vec::new();
    let mut envelopes = Vec::new();
    if has_user_instruction {
        chunks.push(ContextChunk {
            source: SourceKind::UserPrompt,
            trust: TrustLevel::Trusted,
            content: user_instruction,
        });
        let user_env = meta
            .and_then(|m| m.get("dev.phalanx/user_envelope"))
            .and_then(|v| serde_json::from_value::<ProvenanceEnvelope>(v.clone()).ok());
        envelopes.push(user_env);
    }

    let mut has_untrusted_chunks = false;
    if let Some(raw_ctx) = meta.and_then(|m| m.get("dev.phalanx/context")) {
        let parsed: Vec<MetaChunk> = serde_json::from_value(raw_ctx.clone()).map_err(|e| {
            (
                Decision::Block,
                vec![format!("invalid dev.phalanx/context metadata: {e}")],
                tool_name.to_string(),
            )
        })?;
        for c in parsed {
            let env = if c.fragment_id.is_none()
                && c.content_sha256.is_none()
                && c.attestation_mac.is_none()
            {
                None
            } else {
                Some(ProvenanceEnvelope {
                    fragment_id: c.fragment_id.unwrap_or_default(),
                    content_sha256: c.content_sha256.unwrap_or_default(),
                    attestation_mac: c.attestation_mac.unwrap_or_default(),
                })
            };
            envelopes.push(env);
            let chunk = ContextChunk {
                source: map_source(&c.source),
                trust: map_trust(&c.trust),
                content: c.content,
            };
            if chunk.effective_trust() != TrustLevel::Trusted {
                has_untrusted_chunks = true;
            }
            chunks.push(chunk);
        }
    }

    let grants: Vec<IntentGrant> = match meta.and_then(|m| m.get("dev.phalanx/grants")) {
        Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
            (
                Decision::Block,
                vec![format!("invalid dev.phalanx/grants metadata: {e}")],
                tool_name.to_string(),
            )
        })?,
        None => Vec::new(),
    };
    let attested_fields: Vec<AttestedField> =
        match meta.and_then(|m| m.get("dev.phalanx/attested_fields")) {
            Some(v) => serde_json::from_value(v.clone()).map_err(|e| {
                (
                    Decision::Block,
                    vec![format!("invalid dev.phalanx/attested_fields metadata: {e}")],
                    tool_name.to_string(),
                )
            })?,
            None => Vec::new(),
        };
    let payload_label: Option<SecurityLabel> =
        match meta.and_then(|m| m.get("dev.phalanx/payload_label")) {
            Some(v) => Some(serde_json::from_value(v.clone()).map_err(|e| {
                (
                    Decision::Block,
                    vec![format!("invalid dev.phalanx/payload_label metadata: {e}")],
                    tool_name.to_string(),
                )
            })?),
            None => None,
        };

    if cfg.require_context && !has_user_instruction {
        return Err((
            Decision::Block,
            vec![
                "--require-context active: missing _meta[\"dev.phalanx/user_instruction\"]".into(),
            ],
            tool_name.to_string(),
        ));
    }

    let pin_snapshot = pins.lock().map(|r| r.clone()).map_err(|_| {
        (
            Decision::Block,
            vec!["pin lock error".into()],
            tool_name.to_string(),
        )
    })?;
    let active_pins = if cfg.has_pins_source || cfg.tofu_pin {
        Some(&pin_snapshot)
    } else {
        None
    };

    let options = PolicyOptions {
        attest_key: cfg.attest_key.as_deref(),
        require_attestation: cfg.require_attestation,
        envelopes: &envelopes,
        attested_fields: &attested_fields,
        payload_label: payload_label.as_ref(),
        taint_policy: cfg.taint_policy,
        untrusted_has_injection_signal: has_untrusted_high_signal(&chunks),
    };
    let call = ToolCall {
        name: tool_name.to_string(),
        arguments,
        description: None,
        schema: None,
    };
    let report = evaluate_with_full_policy(
        &chunks,
        &call,
        active_pins,
        cfg.manifest.as_ref(),
        &grants,
        &[],
        &options,
    );

    if has_user_instruction || has_untrusted_chunks || cfg.require_context {
        let reject = match report.decision {
            Decision::Allow => false,
            Decision::Ask => !cfg.allow_ask,
            Decision::Block => true,
        };
        if reject {
            return Err((report.decision, report.reasons, tool_name.to_string()));
        }
        return Ok(());
    }

    // Standard MCP client mode (no dev.phalanx/* context):
    // 1. Enforce all hard-floor blocks, manifest declarations, and pin status.
    if report.decision == Decision::Block {
        return Err((Decision::Block, report.reasons, tool_name.to_string()));
    }
    // A tool name is not evidence of what a tool does, so a plain client gets
    // nothing through without a manifest.
    if cfg.manifest.is_none() && !cfg.allow_ask {
        return Err((
            Decision::Ask,
            vec![format!(
                "tool '{tool_name}' cannot be classified without a manifest or user context"
            )],
            tool_name.to_string(),
        ));
    }
    let effect_class = if let Some(ref m) = cfg.manifest {
        match m.get_tool(tool_name) {
            None => {
                return Err((
                    Decision::Ask,
                    vec![format!(
                        "tool '{tool_name}' is not declared in the loaded tool manifest"
                    )],
                    tool_name.to_string(),
                ));
            }
            Some(spec) => {
                let viols = ToolManifest::validate_call_args(spec, &call.arguments);
                if !viols.is_empty() {
                    return Err((Decision::Ask, viols, tool_name.to_string()));
                }
                spec.effect
            }
        }
    } else {
        infer_effect_from_tool_name(tool_name)
    };
    if let Some(reg) = active_pins {
        if !reg.is_pinned(tool_name) && !cfg.tofu_pin {
            return Err((
                Decision::Ask,
                vec![format!("tool '{tool_name}' is not pinned")],
                tool_name.to_string(),
            ));
        }
    }

    // 2. Fail closed on side-effecting tools when no trusted user instruction context is present.
    if effect_class != EffectClass::ReadOnly && !cfg.allow_ask {
        return Err((
            Decision::Ask,
            vec![format!(
                "side-effecting tool '{tool_name}' ({effect_class:?}) requires _meta[\"dev.phalanx/user_instruction\"] context (fail-closed without context)"
            )],
            tool_name.to_string(),
        ));
    }

    // A "read" of an arbitrary URL can carry data out in the address itself.
    if contains_url(&call.arguments) && !cfg.allow_ask {
        return Err((
            Decision::Ask,
            vec![format!(
                "tool '{tool_name}' would contact a URL; requires user context"
            )],
            tool_name.to_string(),
        ));
    }

    eprintln!(
        "[phalanx mcp-proxy] allow (read-only hard-floor mode, no dev.phalanx/user_instruction) -> {tool_name}"
    );
    Ok(())
}

fn contains_url(val: &Value) -> bool {
    match val {
        Value::String(s) => s.contains("://") || s.trim_start().starts_with("//"),
        Value::Array(items) => items.iter().any(contains_url),
        Value::Object(map) => map.values().any(contains_url),
        _ => false,
    }
}

/// Guard `resources/*` requests, which reach files and URLs without a tool call.
fn evaluate_resource(msg: &Value, cfg: &McpProxyConfig) -> Result<(), String> {
    let Some(uri) = msg.pointer("/params/uri").and_then(Value::as_str) else {
        return Err("resource request missing string params.uri".into());
    };
    if let Some(reason) = screen_resource_uri(uri, cfg.manifest.as_ref()) {
        return Err(reason);
    }
    let lower = uri.to_ascii_lowercase();
    if (lower.starts_with("http:") || lower.starts_with("https:")) && !cfg.allow_ask {
        return Err("remote resource URL requires confirmation".into());
    }
    Ok(())
}

pub fn run_mcp_proxy(cfg: McpProxyConfig) -> ExitCode {
    let mut child: Child = match Command::new(&cfg.server_cmd)
        .args(&cfg.server_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "[phalanx mcp-proxy] failed to spawn '{}': {e}",
                cfg.server_cmd
            );
            return ExitCode::FAILURE;
        }
    };

    let Some(mut child_stdin) = child.stdin.take() else {
        eprintln!("[phalanx mcp-proxy] failed to open child stdin");
        return ExitCode::FAILURE;
    };
    let Some(child_stdout) = child.stdout.take() else {
        eprintln!("[phalanx mcp-proxy] failed to open child stdout");
        return ExitCode::FAILURE;
    };

    let out_writer = Arc::new(Mutex::new(io::stdout()));
    let pending: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let pins = Arc::new(Mutex::new(cfg.pins.clone()));
    let poisoned: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));

    let out_bg = Arc::clone(&out_writer);
    let pending_bg = Arc::clone(&pending);
    let pins_bg = Arc::clone(&pins);
    let poisoned_bg = Arc::clone(&poisoned);
    let pins_path_bg = cfg.pins_path.clone();
    let tofu_pin = cfg.tofu_pin;
    let strict_tools = cfg.strict_tools;

    let reader_handle = thread::spawn(move || {
        let reader = BufReader::new(child_stdout);
        for line_res in reader.lines() {
            let Ok(line) = line_res else {
                break;
            };
            if line.trim().is_empty() {
                continue;
            }
            let Ok(msg) = parse_strict_jsonrpc_line(&line) else {
                eprintln!(
                    "[phalanx mcp-proxy] dropped invalid/dup-key JSON line from downstream server"
                );
                continue;
            };
            if !msg.is_object() {
                eprintln!("[phalanx mcp-proxy] dropped non-object/batch JSON frame from downstream server");
                continue;
            }

            // Only responses (no `method` field) may consume a pending client request ID.
            let is_response = msg.get("method").is_none()
                && (msg.get("result").is_some() || msg.get("error").is_some());
            let matched_method = if is_response {
                msg.get("id")
                    .and_then(id_key)
                    .and_then(|k| pending_bg.lock().ok().and_then(|mut m| m.remove(&k)))
            } else {
                None
            };

            let has_tools_payload = msg.get("result").and_then(|r| r.get("tools")).is_some();

            if matched_method.as_deref() == Some("tools/list") || has_tools_payload {
                if let Err((err_msg, viols)) = inspect_tools_list_response(
                    &msg,
                    &pins_bg,
                    pins_path_bg.as_deref(),
                    tofu_pin,
                    strict_tools,
                    &poisoned_bg,
                ) {
                    let id = msg.get("id").cloned().unwrap_or(Value::Null);
                    eprintln!("[phalanx mcp-proxy] {err_msg}");
                    let err = jsonrpc_error(
                        id,
                        -32602,
                        err_msg,
                        Some(json!({
                            "guard": "phalanx",
                            "decision": "block",
                            "reasons": viols,
                        })),
                    );
                    write_json_line(&out_bg, &err);
                    continue;
                }
            }

            write_json_line(&out_bg, &msg);
        }
    });

    let stdin = io::stdin();
    for line_res in BufReader::new(stdin.lock()).lines() {
        let Ok(line) = line_res else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }
        let mut msg = match parse_strict_jsonrpc_line(&line) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[phalanx mcp-proxy] rejected malformed/dup-key client frame: {e}");
                let err = jsonrpc_error(
                    Value::Null,
                    -32700,
                    format!("Phalanx rejected invalid JSON-RPC frame: {e}"),
                    Some(json!({"guard": "phalanx", "decision": "block"})),
                );
                write_json_line(&out_writer, &err);
                continue;
            }
        };
        if !msg.is_object() {
            eprintln!("[phalanx mcp-proxy] rejected non-object/batch client JSON-RPC frame");
            let err = jsonrpc_error(
                Value::Null,
                -32600,
                "Phalanx rejected non-object JSON-RPC frame (batch arrays are disallowed)",
                Some(json!({"guard": "phalanx", "decision": "block"})),
            );
            write_json_line(&out_writer, &err);
            continue;
        }

        // A lenient server may read "Tools/Call" or "tools/call " as a guarded
        // method, so only canonical spellings are forwarded.
        if msg.get("method").is_some_and(|m| !is_canonical_method(m)) {
            eprintln!("[phalanx mcp-proxy] rejected non-canonical JSON-RPC method");
            let err = jsonrpc_error(
                msg.get("id").cloned().unwrap_or(Value::Null),
                -32600,
                "Phalanx rejected a non-canonical JSON-RPC method name",
                Some(json!({"guard": "phalanx", "decision": "block"})),
            );
            write_json_line(&out_writer, &err);
            continue;
        }

        let method = msg
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let id_opt = msg.get("id").cloned();

        if method == "tools/call" {
            let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
            if let Err((dec, reasons, tool_name)) =
                evaluate_tools_call(&params, &cfg, &pins, &poisoned)
            {
                let dec_str = match dec {
                    Decision::Allow => "allow",
                    Decision::Ask => "ask",
                    Decision::Block => "block",
                };
                let joined = reasons.join("; ");
                eprintln!("[phalanx mcp-proxy] {dec_str} tool '{tool_name}': {joined}");
                if let Some(id) = id_opt {
                    let err = jsonrpc_error(
                        id,
                        -32602,
                        format!("Phalanx {dec_str} on tool '{tool_name}': {joined}"),
                        Some(json!({
                            "guard": "phalanx",
                            "decision": dec_str,
                            "tool": tool_name,
                            "reasons": reasons,
                        })),
                    );
                    write_json_line(&out_writer, &err);
                }
                continue;
            }
        } else if matches!(method.as_str(), "resources/read" | "resources/subscribe") {
            if let Err(reason) = evaluate_resource(&msg, &cfg) {
                eprintln!("[phalanx mcp-proxy] block {method}: {reason}");
                if let Some(id) = id_opt {
                    let err = jsonrpc_error(
                        id,
                        -32602,
                        format!("Phalanx blocked {method}: {reason}"),
                        Some(json!({"guard": "phalanx", "decision": "block"})),
                    );
                    write_json_line(&out_writer, &err);
                }
                continue;
            }
        }
        // Private context and MACs never go downstream, whatever the method.
        strip_phalanx_meta(&mut msg);

        if let Some(ref id) = id_opt {
            if !method.is_empty() {
                if let Some(k) = id_key(id) {
                    if let Ok(mut map) = pending.lock() {
                        map.insert(k, method);
                    }
                }
            }
        }

        if let Ok(compact) = serde_json::to_string(&msg) {
            if writeln!(child_stdin, "{compact}").is_err() || child_stdin.flush().is_err() {
                break;
            }
        }
    }

    drop(child_stdin);
    let status = child.wait();
    let _ = reader_handle.join();
    match status {
        Ok(s) if s.success() => ExitCode::SUCCESS,
        Ok(s) => ExitCode::from(s.code().unwrap_or(1).clamp(1, 255) as u8),
        Err(e) => {
            eprintln!("[phalanx mcp-proxy] wait error: {e}");
            ExitCode::FAILURE
        }
    }
}

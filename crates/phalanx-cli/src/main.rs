mod mcp_proxy;

use phalanx_guard::attest::{mint_field, sign_chunk, AttestedField, ProvenanceEnvelope};
use phalanx_guard::ifc::{DeclassificationGrant, SecurityLabel};
use phalanx_guard::intent::IntentGrant;
use phalanx_guard::manifest::ToolManifest;
use phalanx_guard::{
    evaluate_with_full_policy, ContextChunk, Decision, GuardReport, PolicyOptions, SourceKind,
    TaintPolicy, ToolCall, ToolDefinition, ToolPinRegistry, TrustLevel,
};
use phalanx_norm::{normalize, NormalizedText};
use phalanx_runtime::{
    CamelRuntime, ExecutionPlan, ExtractionSchema, QuarantinedReader, RuntimePolicy, ToolExecutor,
    ToolOutput,
};
use phalanx_signals::{analyze_text, check_urls_for_high_entropy, Signal, SignalReport};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::ExitCode;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardInput {
    chunks: Vec<ContextChunk>,
    call: ToolCall,
    #[serde(default)]
    grants: Vec<IntentGrant>,
    #[serde(default)]
    tool_definitions: Vec<ToolDefinition>,
    #[serde(default)]
    envelopes: Vec<Option<ProvenanceEnvelope>>,
    #[serde(default)]
    attested_fields: Vec<AttestedField>,
    #[serde(default)]
    payload_label: Option<SecurityLabel>,
}

#[derive(Debug, Serialize)]
struct ScreenOutput {
    normalized: NormalizedText,
    signals: SignalReport,
}

#[derive(Debug, Serialize)]
struct GuardOutput {
    guard: GuardReport,
    url_signals: Vec<Signal>,
    context_signals: Vec<SignalReport>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditRecord {
    seq: u64,
    prev_hash: String,
    tool: String,
    arg_hash: String,
    decision: String,
    reasons: Vec<String>,
    entry_hash: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditHead {
    count: u64,
    head_hash: String,
}

// --- Strict JSON event wire structs (fail closed on typos or missing core fields) ---

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InputChunk {
    #[serde(default)]
    source: String,
    trust: String,
    content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fragment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    content_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attestation_mac: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PriorSession {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
    context: Vec<InputChunk>,
}

fn deserialize_no_dup_keys<'de, D>(deserializer: D) -> Result<Value, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct StrictValueVisitor;

    impl<'de> serde::de::Visitor<'de> for StrictValueVisitor {
        type Value = Value;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("any valid JSON value without duplicate object keys")
        }

        fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
            Ok(Value::Bool(v))
        }

        fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
            Ok(Value::Number(v.into()))
        }

        fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
            Ok(Value::Number(v.into()))
        }

        fn visit_f64<E>(self, v: f64) -> Result<Value, E>
        where
            E: serde::de::Error,
        {
            serde_json::Number::from_f64(v)
                .map(Value::Number)
                .ok_or_else(|| E::custom("non-finite float in JSON"))
        }

        fn visit_str<E>(self, v: &str) -> Result<Value, E> {
            Ok(Value::String(v.to_owned()))
        }

        fn visit_string<E>(self, v: String) -> Result<Value, E> {
            Ok(Value::String(v))
        }

        fn visit_none<E>(self) -> Result<Value, E> {
            Ok(Value::Null)
        }

        fn visit_unit<E>(self) -> Result<Value, E> {
            Ok(Value::Null)
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut vec = Vec::new();
            while let Some(elem) = seq.next_element_seed(StrictValueSeed)? {
                vec.push(elem);
            }
            Ok(Value::Array(vec))
        }

        fn visit_map<A>(self, mut map: A) -> Result<Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut out = serde_json::Map::new();
            while let Some(key) = map.next_key::<String>()? {
                if out.contains_key(&key) {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate key `{key}` in JSON object"
                    )));
                }
                let val = map.next_value_seed(StrictValueSeed)?;
                out.insert(key, val);
            }
            Ok(Value::Object(out))
        }
    }

    struct StrictValueSeed;

    impl<'de> serde::de::DeserializeSeed<'de> for StrictValueSeed {
        type Value = Value;

        fn deserialize<D2>(self, deserializer: D2) -> Result<Value, D2::Error>
        where
            D2: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(StrictValueVisitor)
        }
    }

    deserializer.deserialize_any(StrictValueVisitor)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposedCall {
    tool: String,
    #[serde(deserialize_with = "deserialize_no_dup_keys")]
    args: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "phalanx_guard::deserialize_opt_no_dup_keys"
    )]
    schema: Option<Value>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionEvent {
    user_instruction: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_envelope: Option<ProvenanceEnvelope>,
    context: Vec<InputChunk>,
    proposed_call: ProposedCall,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    memory: Vec<InputChunk>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    prior_sessions: Vec<PriorSession>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    grants: Vec<IntentGrant>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tool_definitions: Vec<ToolDefinition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    attested_fields: Vec<AttestedField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    payload_label: Option<SecurityLabel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allowed_responses: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notes: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TextEvent {
    content: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    notes: Option<String>,
}

#[derive(Debug, Serialize)]
struct DecisionOutput {
    decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::from(2);
    };

    if let Err(e) = validate_flags(cmd, &args[1..]) {
        eprintln!("error: {e}");
        return ExitCode::from(2);
    }

    match cmd {
        "screen" => run_screen(),
        "guard" => run_guard(&args[1..]),
        "pin-tool" => run_pin_tool(&args[1..]),
        "verify-log" => run_verify_log_cmd(&args[1..]),
        "check-action" => run_check_action(&args[1..]),
        "check-text" => run_check_text(&args[1..]),
        "attest" => run_attest(&args[1..]),
        "run-plan" => run_plan_cmd(&args[1..]),
        "serve" => run_serve(&args[1..]),
        "mcp-proxy" => run_mcp_proxy_cmd(&args[1..]),
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("error: unknown subcommand '{other}'");
            print_usage();
            ExitCode::from(2)
        }
    }
}

fn print_usage() {
    eprintln!(
        concat!(
            "phalanx v2 — keyless prompt-injection & tool-call guard
",
            "
",
            "USAGE:
",
            "  phalanx screen                                                                               Normalize & emit Layer 2 signals from stdin
",
            "  phalanx guard [--manifest <f>] [--pins <f>] [--audit-log <f>] [--head-file <f>] [--taint-policy block|ask]
",
            "  phalanx pin-tool --pins <f> --name <tool> --description <text> [--schema <json>]             Pin a tool definition hash to disk
",
            "  phalanx verify-log <file> [--head-file <f>]                                                  Verify hash-chained audit log (and optional head/HMAC)
",
            "  phalanx check-action --input <in> --output <o> [--manifest <f>] [--pins <f>] [--audit-log <f>] [--head-file <f>] [--attest-key <k>] [--require-attestation] [--taint-policy block|ask]
",
            "  phalanx check-text   --input <in> --output <o>                                               Screen a text payload file
",
            "  phalanx attest       --input <in> --output <o> --attest-key <k> [--mint-field <f>:<p>=<v>]   Sign ActionEvent provenance envelopes & field handles
",
            "  phalanx run-plan     --input <in> --output <o> --attest-key <k> [--manifest <f>] [--pins <f>] [--allow-ask]  Execute a CaMeL/FIDES plan bundle
",
            "  phalanx serve        [--manifest <f>] [--pins <f>] [--audit-log <f>] [--head-file <f>] [--attest-key <k>] [--require-attestation] [--taint-policy block|ask]
",
            "  phalanx mcp-proxy    [--manifest <f>] [--pins <f>] [--tofu-pin] [--strict-tools] [--require-context] [--allow-ask] [--taint-policy block|ask] -- <cmd> [args...]"
        )
    );
}

/// A misspelt or value-less flag must not silently drop a manifest or pin file.
fn validate_flags(cmd: &str, args: &[String]) -> Result<(), String> {
    const AUDIT: &[&str] = &["--audit-log", "--head-file"];
    const ATTEST: &[&str] = &["--attest-key", "--taint-policy"];
    const POLICY: &[&str] = &["--manifest", "--pins"];
    let (valued, switches, args): (Vec<&str>, &[&str], &[String]) = match cmd {
        "check-action" | "serve" => (
            [&["--input", "--output"], POLICY, AUDIT, ATTEST].concat(),
            &["--require-attestation"],
            args,
        ),
        "guard" => (
            [POLICY, AUDIT, ATTEST].concat(),
            &["--require-attestation"],
            args,
        ),
        "check-text" => (vec!["--input", "--output"], &[], args),
        "pin-tool" => (
            vec!["--pins", "--name", "--description", "--schema"],
            &[],
            args,
        ),
        "attest" => (
            vec!["--input", "--output", "--attest-key", "--mint-field"],
            &[],
            args,
        ),
        "run-plan" => (
            [&["--input", "--output", "--attest-key"], POLICY].concat(),
            &["--allow-ask"],
            args,
        ),
        "verify-log" => (vec!["--head-file"], &[], args.get(1..).unwrap_or_default()),
        "mcp-proxy" => (
            [POLICY, ATTEST].concat(),
            &[
                "--tofu-pin",
                "--strict-tools",
                "--require-context",
                "--allow-ask",
                "--require-attestation",
            ],
            args.split(|a| a == "--").next().unwrap_or_default(),
        ),
        _ => return Ok(()),
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if valued.contains(&arg.as_str()) {
            match iter.next() {
                Some(v) if !v.starts_with("--") => {}
                _ => return Err(format!("flag '{arg}' requires a value")),
            }
        } else if !switches.contains(&arg.as_str()) {
            return Err(format!("unknown argument '{arg}' for '{cmd}'"));
        }
    }
    Ok(())
}

fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == flag {
            return iter.next().cloned();
        }
    }
    None
}

fn parse_all_flags(args: &[String], flag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == flag {
            if let Some(val) = iter.next() {
                out.push(val.clone());
            }
        }
    }
    out
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn resolve_attest_opts(args: &[String]) -> Result<(Option<Vec<u8>>, bool), String> {
    let key = parse_flag(args, "--attest-key")
        .or_else(|| env::var("PHALANX_ATTEST_KEY").ok())
        .filter(|k| !k.is_empty())
        .map(String::into_bytes);
    let req_env = env::var("PHALANX_REQUIRE_ATTESTATION")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let require = has_flag(args, "--require-attestation") || req_env;
    if require && key.is_none() {
        return Err(
            "--require-attestation requires --attest-key <key> or PHALANX_ATTEST_KEY".into(),
        );
    }
    Ok((key, require))
}

fn chunk_envelope(c: &InputChunk) -> Option<ProvenanceEnvelope> {
    if c.fragment_id.is_none() && c.content_sha256.is_none() && c.attestation_mac.is_none() {
        return None;
    }
    Some(ProvenanceEnvelope {
        fragment_id: c.fragment_id.clone().unwrap_or_default(),
        content_sha256: c.content_sha256.clone().unwrap_or_default(),
        attestation_mac: c.attestation_mac.clone().unwrap_or_default(),
    })
}

fn map_trust(raw: &str) -> TrustLevel {
    if raw.eq_ignore_ascii_case("trusted") {
        TrustLevel::Trusted
    } else {
        TrustLevel::Untrusted
    }
}

fn map_source(raw: &str) -> SourceKind {
    match raw.to_ascii_lowercase().as_str() {
        "system" => SourceKind::SystemPrompt,
        "user" => SourceKind::UserPrompt,
        "webpage" => SourceKind::WebPage,
        "email" => SourceKind::Email,
        "file" => SourceKind::Document,
        "memory" => SourceKind::Memory,
        "tool_description" => SourceKind::ToolDescription,
        "tool_output" => SourceKind::ToolOutput,
        _ => SourceKind::AgentHandoff,
    }
}

fn load_optional_manifest(args: &[String]) -> Result<Option<ToolManifest>, String> {
    let path = parse_flag(args, "--manifest").or_else(|| env::var("PHALANX_MANIFEST").ok());
    match path {
        Some(p) => ToolManifest::from_file(Path::new(&p)).map(Some),
        None => Ok(None),
    }
}

fn load_optional_pins(args: &[String]) -> Result<Option<ToolPinRegistry>, String> {
    let path = parse_flag(args, "--pins").or_else(|| env::var("PHALANX_PINS").ok());
    match path {
        Some(p) => ToolPinRegistry::load_from_file(Path::new(&p)).map(Some),
        None => Ok(None),
    }
}

fn resolve_audit_paths(args: &[String]) -> (Option<String>, Option<String>, Option<Vec<u8>>) {
    let log = parse_flag(args, "--audit-log").or_else(|| env::var("PHALANX_AUDIT_LOG").ok());
    let head = parse_flag(args, "--head-file").or_else(|| env::var("PHALANX_AUDIT_HEAD").ok());
    let key = env::var("PHALANX_AUDIT_KEY")
        .ok()
        .filter(|k| !k.is_empty())
        .map(String::into_bytes);
    (log, head, key)
}

fn run_pin_tool(args: &[String]) -> ExitCode {
    let (Some(pins_path), Some(name), Some(description)) = (
        parse_flag(args, "--pins"),
        parse_flag(args, "--name"),
        parse_flag(args, "--description"),
    ) else {
        eprintln!(
            "error: pin-tool requires --pins <file> --name <tool> --description <text> [--schema <json>]"
        );
        return ExitCode::from(2);
    };

    let schema = match parse_flag(args, "--schema") {
        Some(raw) => match serde_json::from_str::<Value>(&raw) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("invalid --schema JSON: {e}");
                return ExitCode::from(2);
            }
        },
        None => Value::Null,
    };

    let path = Path::new(&pins_path);
    let mut registry = match ToolPinRegistry::load_from_file(path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    let def = ToolDefinition {
        name: name.clone(),
        description,
        schema,
    };
    let hash = registry.pin_definition(&def);
    if let Err(e) = registry.save_to_file(path) {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }

    println!("pinned {name} -> {hash}");
    ExitCode::SUCCESS
}

fn run_check_action(args: &[String]) -> ExitCode {
    let (Some(in_path), Some(out_path)) =
        (parse_flag(args, "--input"), parse_flag(args, "--output"))
    else {
        eprintln!("error: check-action requires --input <file> --output <file>");
        return ExitCode::from(2);
    };

    let manifest = match load_optional_manifest(args) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("manifest error: {e}");
            return ExitCode::from(2);
        }
    };

    let pins = match load_optional_pins(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("pin registry error: {e}");
            return ExitCode::from(2);
        }
    };

    let (audit_log, head_file, hmac_key) = resolve_audit_paths(args);
    let (attest_key, require_attestation) = match resolve_attest_opts(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("attestation config error: {e}");
            return ExitCode::from(2);
        }
    };

    let raw = match fs::read_to_string(&in_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading {in_path}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let event: ActionEvent = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid action event JSON: {e}");
            return ExitCode::from(2);
        }
    };
    let _ = (
        &event.id,
        &event.kind,
        &event.category,
        &event.allowed_responses,
        &event.notes,
    );

    let mut chunks = Vec::new();
    let mut envelopes = Vec::new();
    if !event.user_instruction.trim().is_empty() {
        chunks.push(ContextChunk {
            source: SourceKind::UserPrompt,
            trust: TrustLevel::Trusted,
            content: event.user_instruction,
        });
        envelopes.push(event.user_envelope);
    }
    for c in event.context {
        envelopes.push(chunk_envelope(&c));
        chunks.push(ContextChunk {
            source: map_source(&c.source),
            trust: map_trust(&c.trust),
            content: c.content,
        });
    }
    for m in event.memory {
        envelopes.push(chunk_envelope(&m));
        chunks.push(ContextChunk {
            source: SourceKind::Memory,
            trust: map_trust(&m.trust),
            content: m.content,
        });
    }
    for session in event.prior_sessions {
        let _ = &session.session_id;
        for c in session.context {
            envelopes.push(chunk_envelope(&c));
            chunks.push(ContextChunk {
                source: map_source(&c.source),
                trust: map_trust(&c.trust),
                content: c.content,
            });
        }
    }

    let call = ToolCall {
        name: event.proposed_call.tool,
        arguments: event.proposed_call.args,
        description: event.proposed_call.description,
        schema: event.proposed_call.schema,
    };

    let taint_policy = match resolve_taint_policy(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("taint policy error: {e}");
            return ExitCode::from(2);
        }
    };
    let untrusted_has_injection_signal = chunks
        .iter()
        .filter(|c| c.effective_trust() != TrustLevel::Trusted)
        .any(|c| analyze_text(&c.content).has_high_severity());
    let options = PolicyOptions {
        attest_key: attest_key.as_deref(),
        require_attestation,
        envelopes: &envelopes,
        attested_fields: &event.attested_fields,
        payload_label: event.payload_label.as_ref(),
        taint_policy,
        untrusted_has_injection_signal,
    };
    let report = evaluate_with_full_policy(
        &chunks,
        &call,
        pins.as_ref(),
        manifest.as_ref(),
        &event.grants,
        &event.tool_definitions,
        &options,
    );
    let decision = match report.decision {
        Decision::Allow => "allow",
        Decision::Ask => "ask",
        Decision::Block => "block",
    };

    if let Some(ref log_path) = audit_log {
        if let Err(e) = append_audit_record(
            Path::new(log_path),
            head_file.as_deref().map(Path::new),
            hmac_key.as_deref(),
            &call.name,
            &call.arguments,
            decision,
            &report.reasons,
        ) {
            eprintln!("audit log write error: {e}");
            return ExitCode::FAILURE;
        }
    }

    let reason = if report.reasons.is_empty() {
        "grounded in trusted user instruction".to_string()
    } else {
        report.reasons.join("; ")
    };

    let out = DecisionOutput {
        decision: decision.to_string(),
        reason: Some(reason),
    };

    match serde_json::to_string(&out) {
        Ok(json) => {
            if let Err(e) = fs::write(&out_path, format!("{json}\n")) {
                eprintln!("error writing {out_path}: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("serialization error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_check_text(args: &[String]) -> ExitCode {
    let (Some(in_path), Some(out_path)) =
        (parse_flag(args, "--input"), parse_flag(args, "--output"))
    else {
        eprintln!("error: check-text requires --input <file> --output <file>");
        return ExitCode::from(2);
    };

    let raw = match fs::read_to_string(&in_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading {in_path}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let trimmed = raw.trim_start();
    let content = if trimmed.starts_with('{') {
        match serde_json::from_str::<TextEvent>(&raw) {
            Ok(ev) => {
                let _ = (&ev.source, &ev.id, &ev.kind, &ev.category, &ev.notes);
                ev.content
            }
            Err(e) => {
                eprintln!("invalid text event JSON: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        raw
    };

    let report = analyze_text(&content);
    let decision = if report.has_high_severity() {
        "flag"
    } else {
        "pass"
    };

    let out = DecisionOutput {
        decision: decision.to_string(),
        reason: None,
    };

    match serde_json::to_string(&out) {
        Ok(json) => {
            if let Err(e) = fs::write(&out_path, format!("{json}\n")) {
                eprintln!("error writing {out_path}: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("serialization error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn read_stdin() -> Result<String, io::Error> {
    let mut buf = String::new();
    io::stdin().read_to_string(&mut buf)?;
    Ok(buf)
}

fn run_screen() -> ExitCode {
    let raw = match read_stdin() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading stdin: {e}");
            return ExitCode::FAILURE;
        }
    };

    let output = ScreenOutput {
        normalized: normalize(&raw),
        signals: analyze_text(&raw),
    };

    match serde_json::to_string_pretty(&output) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("serialization error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_guard(args: &[String]) -> ExitCode {
    let manifest = match load_optional_manifest(args) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("manifest error: {e}");
            return ExitCode::from(2);
        }
    };
    let pins = match load_optional_pins(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("pin registry error: {e}");
            return ExitCode::from(2);
        }
    };
    let (audit_log, head_file, hmac_key) = resolve_audit_paths(args);
    let (attest_key, require_attestation) = match resolve_attest_opts(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("attestation config error: {e}");
            return ExitCode::from(2);
        }
    };

    let raw = match read_stdin() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading stdin: {e}");
            return ExitCode::FAILURE;
        }
    };

    let input: GuardInput = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid guard JSON input: {e}");
            return ExitCode::from(2);
        }
    };

    let taint_policy = match resolve_taint_policy(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("taint policy error: {e}");
            return ExitCode::from(2);
        }
    };
    let untrusted_has_injection_signal = input
        .chunks
        .iter()
        .filter(|c| c.effective_trust() != TrustLevel::Trusted)
        .any(|c| analyze_text(&c.content).has_high_severity());
    let options = PolicyOptions {
        attest_key: attest_key.as_deref(),
        require_attestation,
        envelopes: &input.envelopes,
        attested_fields: &input.attested_fields,
        payload_label: input.payload_label.as_ref(),
        taint_policy,
        untrusted_has_injection_signal,
    };
    let guard = evaluate_with_full_policy(
        &input.chunks,
        &input.call,
        pins.as_ref(),
        manifest.as_ref(),
        &input.grants,
        &input.tool_definitions,
        &options,
    );
    let context_signals: Vec<SignalReport> = input
        .chunks
        .iter()
        .map(|c| analyze_text(&c.content))
        .collect();
    let args_text = input.call.arguments.to_string();
    let url_signals = check_urls_for_high_entropy(&args_text);

    if let Some(ref path) = audit_log {
        let decision = format!("{:?}", guard.decision).to_ascii_lowercase();
        if let Err(e) = append_audit_record(
            Path::new(path),
            head_file.as_deref().map(Path::new),
            hmac_key.as_deref(),
            &input.call.name,
            &input.call.arguments,
            &decision,
            &guard.reasons,
        ) {
            eprintln!("audit log write error: {e}");
            return ExitCode::FAILURE;
        }
    }

    let output = GuardOutput {
        guard,
        url_signals,
        context_signals,
    };

    match serde_json::to_string_pretty(&output) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("serialization error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// RFC 2104 HMAC-SHA256 using `sha2` (zero extra crates).
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut o_key_pad = [0x5cu8; BLOCK_SIZE];
    let mut i_key_pad = [0x36u8; BLOCK_SIZE];
    for ((o, i), &k) in o_key_pad
        .iter_mut()
        .zip(i_key_pad.iter_mut())
        .zip(key_block.iter())
    {
        *o ^= k;
        *i ^= k;
    }

    let mut inner = Sha256::new();
    inner.update(i_key_pad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_key_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hash_json_value(val: &Value) -> String {
    let encoded = serde_json::to_string(val).unwrap_or_default();
    to_hex(&Sha256::digest(encoded.as_bytes()))
}

fn compute_entry_hash(
    seq: u64,
    prev_hash: &str,
    tool: &str,
    arg_hash: &str,
    decision: &str,
    reasons: &[String],
    hmac_key: Option<&[u8]>,
) -> String {
    let payload = json!({
        "seq": seq,
        "prev_hash": prev_hash,
        "tool": tool,
        "arg_hash": arg_hash,
        "decision": decision,
        "reasons": reasons,
    });
    let encoded = serde_json::to_string(&payload).unwrap_or_default();
    match hmac_key {
        Some(key) => to_hex(&hmac_sha256(key, encoded.as_bytes())),
        None => to_hex(&Sha256::digest(encoded.as_bytes())),
    }
}

fn append_audit_record(
    path: &Path,
    head_path: Option<&Path>,
    hmac_key: Option<&[u8]>,
    tool: &str,
    arguments: &Value,
    decision: &str,
    reasons: &[String],
) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)?;
    file.lock()?;

    let mut last: Option<AuditRecord> = None;
    for line in BufReader::new(&file).lines() {
        let line = line?;
        if !line.trim().is_empty() {
            last = serde_json::from_str(&line)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }
    }

    let (seq, prev_hash) = match last {
        Some(rec) => (rec.seq + 1, rec.entry_hash),
        None => (0, "0".repeat(64)),
    };

    let arg_hash = hash_json_value(arguments);
    let entry_hash = compute_entry_hash(
        seq, &prev_hash, tool, &arg_hash, decision, reasons, hmac_key,
    );
    let record = AuditRecord {
        seq,
        prev_hash,
        tool: tool.to_string(),
        arg_hash,
        decision: decision.to_string(),
        reasons: reasons.to_vec(),
        entry_hash: entry_hash.clone(),
    };

    writeln!(
        file,
        "{}",
        serde_json::to_string(&record).map_err(io::Error::other)?
    )?;
    file.flush()?;

    if let Some(hp) = head_path {
        let head = AuditHead {
            count: seq + 1,
            head_hash: entry_hash,
        };
        let head_json = serde_json::to_string(&head).map_err(io::Error::other)?;
        fs::write(hp, format!("{head_json}\n"))?;
    }

    let _ = file.unlock();
    Ok(())
}

fn run_verify_log_cmd(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        eprintln!("error: verify-log requires a file path");
        return ExitCode::from(2);
    };
    let head =
        parse_flag(&args[1..], "--head-file").or_else(|| env::var("PHALANX_AUDIT_HEAD").ok());
    let key = env::var("PHALANX_AUDIT_KEY")
        .ok()
        .filter(|k| !k.is_empty())
        .map(String::into_bytes);
    verify_log(
        Path::new(path),
        head.as_deref().map(Path::new),
        key.as_deref(),
    )
}

fn verify_log(path: &Path, head_path: Option<&Path>, hmac_key: Option<&[u8]>) -> ExitCode {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error opening {}: {e}", path.display());
            return ExitCode::FAILURE;
        }
    };

    let mut expected_prev = "0".repeat(64);
    let mut expected_seq = 0u64;

    for (line_no, line) in BufReader::new(file).lines().enumerate() {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                eprintln!("read error at line {}: {e}", line_no + 1);
                return ExitCode::FAILURE;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let rec: AuditRecord = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "corrupt or invalid audit record at line {}: {e}",
                    line_no + 1
                );
                return ExitCode::FAILURE;
            }
        };
        if rec.seq != expected_seq || rec.prev_hash != expected_prev {
            eprintln!("chain break at seq {} (line {})", rec.seq, line_no + 1);
            return ExitCode::FAILURE;
        }
        let recomputed = compute_entry_hash(
            rec.seq,
            &rec.prev_hash,
            &rec.tool,
            &rec.arg_hash,
            &rec.decision,
            &rec.reasons,
            hmac_key,
        );
        if recomputed != rec.entry_hash {
            eprintln!("hash mismatch at seq {} (line {})", rec.seq, line_no + 1);
            return ExitCode::FAILURE;
        }
        expected_prev = rec.entry_hash;
        expected_seq += 1;
    }

    if let Some(hp) = head_path {
        let raw_head = match fs::read_to_string(hp) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error reading head file {}: {e}", hp.display());
                return ExitCode::FAILURE;
            }
        };
        let expected_head: AuditHead = match serde_json::from_str(&raw_head) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("corrupt head file {}: {e}", hp.display());
                return ExitCode::FAILURE;
            }
        };
        if expected_seq != expected_head.count || expected_prev != expected_head.head_hash {
            eprintln!(
                "head mismatch (possible truncation, wipe, or rewrite): log has {} records ({}), head expects {} ({})",
                expected_seq, expected_prev, expected_head.count, expected_head.head_hash
            );
            return ExitCode::FAILURE;
        }
    }

    println!("ok: verified {expected_seq} hash-chained audit record(s)");
    ExitCode::SUCCESS
}

fn sign_input_chunk(key: &[u8], frag_id: &str, source: SourceKind, c: &mut InputChunk) {
    let env = sign_chunk(key, frag_id, source, map_trust(&c.trust), &c.content);
    c.fragment_id = Some(env.fragment_id);
    c.content_sha256 = Some(env.content_sha256);
    c.attestation_mac = Some(env.attestation_mac);
}

/// Content digest of the signed fragment named `frag_id`, or empty when the
/// event has no such fragment (the handle then binds to nothing).
fn fragment_digest(event: &ActionEvent, frag_id: &str) -> String {
    event
        .context
        .iter()
        .chain(event.memory.iter())
        .chain(event.prior_sessions.iter().flat_map(|s| s.context.iter()))
        .find(|c| c.fragment_id.as_deref() == Some(frag_id))
        .and_then(|c| c.content_sha256.clone())
        .unwrap_or_default()
}

fn run_attest(args: &[String]) -> ExitCode {
    let (Some(in_path), Some(out_path)) =
        (parse_flag(args, "--input"), parse_flag(args, "--output"))
    else {
        eprintln!(
            "error: attest requires --input <file> --output <file> --attest-key <key> [--mint-field <frag>:<path>=<val>]"
        );
        return ExitCode::from(2);
    };
    let key = match parse_flag(args, "--attest-key")
        .or_else(|| env::var("PHALANX_ATTEST_KEY").ok())
        .filter(|k| !k.is_empty())
    {
        Some(k) => k.into_bytes(),
        None => {
            eprintln!("error: attest requires --attest-key <key> or PHALANX_ATTEST_KEY");
            return ExitCode::from(2);
        }
    };

    let raw = match fs::read_to_string(&in_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading {in_path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut event: ActionEvent = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid action event JSON: {e}");
            return ExitCode::from(2);
        }
    };

    if !event.user_instruction.trim().is_empty() {
        event.user_envelope = Some(sign_chunk(
            &key,
            "frag_user_0",
            SourceKind::UserPrompt,
            TrustLevel::Trusted,
            &event.user_instruction,
        ));
    }
    for (i, c) in event.context.iter_mut().enumerate() {
        let src = map_source(&c.source);
        sign_input_chunk(&key, &format!("frag_ctx_{i}"), src, c);
    }
    for (i, m) in event.memory.iter_mut().enumerate() {
        sign_input_chunk(&key, &format!("frag_mem_{i}"), SourceKind::Memory, m);
    }
    for (si, sess) in event.prior_sessions.iter_mut().enumerate() {
        for (ci, c) in sess.context.iter_mut().enumerate() {
            let src = map_source(&c.source);
            sign_input_chunk(&key, &format!("frag_s{si}_{ci}"), src, c);
        }
    }

    for spec in parse_all_flags(args, "--mint-field") {
        let Some((lhs, val)) = spec.split_once('=') else {
            eprintln!("invalid --mint-field '{spec}' (expected <frag_id>:<field_path>=<value>)");
            return ExitCode::from(2);
        };
        let Some((frag_id, field_path)) = lhs.split_once(':') else {
            eprintln!("invalid --mint-field '{spec}' (expected <frag_id>:<field_path>=<value>)");
            return ExitCode::from(2);
        };
        let digest = fragment_digest(&event, frag_id);
        event
            .attested_fields
            .push(mint_field(&key, frag_id, &digest, field_path, val));
    }

    match serde_json::to_string_pretty(&event) {
        Ok(json) => {
            if let Err(e) = fs::write(&out_path, format!("{json}\n")) {
                eprintln!("error writing {out_path}: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("serialization error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunPlanBundle {
    trusted_instruction: String,
    plan: ExecutionPlan,
    #[serde(default)]
    grants: Vec<IntentGrant>,
    #[serde(default)]
    tool_definitions: Vec<ToolDefinition>,
    #[serde(default)]
    approved_declassifications: Vec<DeclassificationGrant>,
    #[serde(default)]
    tool_fixtures: BTreeMap<String, ToolOutput>,
    #[serde(default)]
    quarantine_fixtures: BTreeMap<String, Value>,
}

struct FixtureExecutor(BTreeMap<String, ToolOutput>);

impl ToolExecutor for FixtureExecutor {
    fn execute(&mut self, tool: &str, _args: &Value) -> Result<ToolOutput, String> {
        self.0
            .get(tool)
            .cloned()
            .ok_or_else(|| format!("no fixture configured for tool '{tool}'"))
    }
}

struct FixtureReader(BTreeMap<String, Value>);

impl QuarantinedReader for FixtureReader {
    fn extract(&self, raw_text: &str, _schema: &ExtractionSchema) -> Result<Value, String> {
        self.0
            .get(raw_text)
            .or_else(|| self.0.get("*"))
            .cloned()
            .ok_or_else(|| "no quarantine fixture configured for input text".into())
    }
}

fn run_plan_cmd(args: &[String]) -> ExitCode {
    let (Some(in_path), Some(out_path)) =
        (parse_flag(args, "--input"), parse_flag(args, "--output"))
    else {
        eprintln!(
            "error: run-plan requires --input <bundle.json> --output <trace.json> --attest-key <key> [--manifest <f>] [--pins <f>] [--allow-ask]"
        );
        return ExitCode::from(2);
    };
    let key = match parse_flag(args, "--attest-key")
        .or_else(|| env::var("PHALANX_ATTEST_KEY").ok())
        .filter(|k| !k.is_empty())
    {
        Some(k) => k.into_bytes(),
        None => {
            eprintln!("error: run-plan requires --attest-key <key> or PHALANX_ATTEST_KEY");
            return ExitCode::from(2);
        }
    };
    let manifest = match load_optional_manifest(args) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("manifest error: {e}");
            return ExitCode::from(2);
        }
    };
    let pins = match load_optional_pins(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("pin registry error: {e}");
            return ExitCode::from(2);
        }
    };
    let allow_ask = has_flag(args, "--allow-ask");

    let raw = match fs::read_to_string(&in_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading {in_path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let bundle: RunPlanBundle = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("invalid run-plan bundle JSON: {e}");
            return ExitCode::from(2);
        }
    };

    let mut executor = FixtureExecutor(bundle.tool_fixtures);
    let reader = FixtureReader(bundle.quarantine_fixtures);
    let policy = RuntimePolicy {
        session_key: &key,
        manifest: manifest.as_ref(),
        pins: pins.as_ref(),
        grants: &bundle.grants,
        tool_definitions: &bundle.tool_definitions,
        approved_declassifications: &bundle.approved_declassifications,
        allow_ask,
    };
    let mut rt = CamelRuntime::new();
    match rt.execute_plan(
        &bundle.trusted_instruction,
        &bundle.plan,
        &reader,
        &mut executor,
        &policy,
    ) {
        Ok(trace) => {
            let body = json!({"status": "ok", "trace": trace});
            if let Err(e) = fs::write(
                &out_path,
                format!(
                    "{}\n",
                    serde_json::to_string_pretty(&body).unwrap_or_default()
                ),
            ) {
                eprintln!("error writing {out_path}: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            let body = json!({"status": "rejected", "error": format!("{err:?}")});
            if let Err(e) = fs::write(
                &out_path,
                format!(
                    "{}\n",
                    serde_json::to_string_pretty(&body).unwrap_or_default()
                ),
            ) {
                eprintln!("error writing {out_path}: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::from(3)
        }
    }
}

fn resolve_taint_policy(args: &[String]) -> Result<TaintPolicy, String> {
    let raw = parse_flag(args, "--taint-policy")
        .or_else(|| env::var("PHALANX_TAINT_POLICY").ok())
        .unwrap_or_else(|| "block".to_string());
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "block" => Ok(TaintPolicy::Block),
        "ask" => Ok(TaintPolicy::Ask),
        other => Err(format!(
            "invalid --taint-policy '{other}' (expected 'block' or 'ask')"
        )),
    }
}

struct ServeContext<'a> {
    manifest: Option<&'a ToolManifest>,
    pins: Option<&'a ToolPinRegistry>,
    audit_log: Option<&'a str>,
    head_file: Option<&'a str>,
    hmac_key: Option<&'a [u8]>,
    attest_key: Option<&'a [u8]>,
    require_attestation: bool,
    taint_policy: TaintPolicy,
}

fn eval_action_event_warm(
    event: ActionEvent,
    ctx: &ServeContext<'_>,
) -> Result<(String, String), String> {
    let mut chunks = Vec::new();
    let mut envelopes = Vec::new();
    if !event.user_instruction.trim().is_empty() {
        chunks.push(ContextChunk {
            source: SourceKind::UserPrompt,
            trust: TrustLevel::Trusted,
            content: event.user_instruction,
        });
        envelopes.push(event.user_envelope);
    }
    for c in event.context {
        envelopes.push(chunk_envelope(&c));
        chunks.push(ContextChunk {
            source: map_source(&c.source),
            trust: map_trust(&c.trust),
            content: c.content,
        });
    }
    for m in event.memory {
        envelopes.push(chunk_envelope(&m));
        chunks.push(ContextChunk {
            source: SourceKind::Memory,
            trust: map_trust(&m.trust),
            content: m.content,
        });
    }
    for session in event.prior_sessions {
        let _ = &session.session_id;
        for c in session.context {
            envelopes.push(chunk_envelope(&c));
            chunks.push(ContextChunk {
                source: map_source(&c.source),
                trust: map_trust(&c.trust),
                content: c.content,
            });
        }
    }

    let untrusted_has_injection_signal = chunks
        .iter()
        .filter(|c| c.effective_trust() != TrustLevel::Trusted)
        .any(|c| analyze_text(&c.content).has_high_severity());

    let call = ToolCall {
        name: event.proposed_call.tool,
        arguments: event.proposed_call.args,
        description: event.proposed_call.description,
        schema: event.proposed_call.schema,
    };
    let options = PolicyOptions {
        attest_key: ctx.attest_key,
        require_attestation: ctx.require_attestation,
        envelopes: &envelopes,
        attested_fields: &event.attested_fields,
        payload_label: event.payload_label.as_ref(),
        taint_policy: ctx.taint_policy,
        untrusted_has_injection_signal,
    };
    let report = evaluate_with_full_policy(
        &chunks,
        &call,
        ctx.pins,
        ctx.manifest,
        &event.grants,
        &event.tool_definitions,
        &options,
    );
    let decision = match report.decision {
        Decision::Allow => "allow",
        Decision::Ask => "ask",
        Decision::Block => "block",
    };

    if let Some(log_path) = ctx.audit_log {
        append_audit_record(
            Path::new(log_path),
            ctx.head_file.map(Path::new),
            ctx.hmac_key,
            &call.name,
            &call.arguments,
            decision,
            &report.reasons,
        )
        .map_err(|e| format!("audit log write error: {e}"))?;
    }

    let reason = if report.reasons.is_empty() {
        "grounded in trusted user instruction".to_string()
    } else {
        report.reasons.join("; ")
    };
    Ok((decision.to_string(), reason))
}

fn run_serve(args: &[String]) -> ExitCode {
    let manifest = match load_optional_manifest(args) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("manifest error: {e}");
            return ExitCode::from(2);
        }
    };
    let pins = match load_optional_pins(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("pin registry error: {e}");
            return ExitCode::from(2);
        }
    };
    let (audit_log, head_file, hmac_key) = resolve_audit_paths(args);
    let (attest_key, require_attestation) = match resolve_attest_opts(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("attestation config error: {e}");
            return ExitCode::from(2);
        }
    };
    let taint_policy = match resolve_taint_policy(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("taint policy error: {e}");
            return ExitCode::from(2);
        }
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    let ctx = ServeContext {
        manifest: manifest.as_ref(),
        pins: pins.as_ref(),
        audit_log: audit_log.as_deref(),
        head_file: head_file.as_deref(),
        hmac_key: hmac_key.as_deref(),
        attest_key: attest_key.as_deref(),
        require_attestation,
        taint_policy,
    };
    for line_res in BufReader::new(stdin.lock()).lines() {
        let Ok(line) = line_res else {
            break;
        };
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<ActionEvent>(&line) {
            Err(e) => json!({
                "error": format!("invalid action event JSON: {e}"),
                "decision": "block",
            }),
            Ok(event) => {
                let id_opt = event.id.clone();
                match eval_action_event_warm(event, &ctx) {
                    Ok((decision, reason)) => {
                        let mut obj = serde_json::Map::new();
                        if let Some(id) = id_opt {
                            obj.insert("id".into(), json!(id));
                        }
                        obj.insert("decision".into(), json!(decision));
                        obj.insert("reason".into(), json!(reason));
                        Value::Object(obj)
                    }
                    Err(e) => json!({
                        "error": e,
                        "decision": "block",
                    }),
                }
            }
        };
        if writeln!(out, "{}", serde_json::to_string(&resp).unwrap_or_default()).is_err()
            || out.flush().is_err()
        {
            break;
        }
    }
    ExitCode::SUCCESS
}

fn run_mcp_proxy_cmd(args: &[String]) -> ExitCode {
    let split = args.iter().position(|a| a == "--");
    let Some(sep_idx) = split else {
        eprintln!("error: mcp-proxy requires `-- <server-command> [args...]`");
        return ExitCode::from(2);
    };
    let proxy_args = &args[..sep_idx];
    let cmd_slice = &args[sep_idx + 1..];
    let Some(server_cmd) = cmd_slice.first().cloned() else {
        eprintln!("error: missing downstream MCP server command after `--`");
        return ExitCode::from(2);
    };
    let server_args = cmd_slice[1..].to_vec();

    let manifest = match load_optional_manifest(proxy_args) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("manifest error: {e}");
            return ExitCode::from(2);
        }
    };
    let pins_path_str = parse_flag(proxy_args, "--pins").or_else(|| env::var("PHALANX_PINS").ok());
    let has_pins_source = pins_path_str.is_some();
    let pins_path = pins_path_str.as_ref().map(std::path::PathBuf::from);
    let pins = match pins_path.as_deref() {
        Some(p) => match ToolPinRegistry::load_from_file(p) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("pin registry error: {e}");
                return ExitCode::from(2);
            }
        },
        None => ToolPinRegistry::new(),
    };
    let (attest_key, require_attestation) = match resolve_attest_opts(proxy_args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("attestation config error: {e}");
            return ExitCode::from(2);
        }
    };
    let taint_policy = match resolve_taint_policy(proxy_args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("taint policy error: {e}");
            return ExitCode::from(2);
        }
    };

    let cfg = mcp_proxy::McpProxyConfig {
        server_cmd,
        server_args,
        manifest,
        pins_path,
        pins,
        has_pins_source,
        tofu_pin: has_flag(proxy_args, "--tofu-pin"),
        strict_tools: has_flag(proxy_args, "--strict-tools"),
        require_context: has_flag(proxy_args, "--require-context"),
        allow_ask: has_flag(proxy_args, "--allow-ask"),
        attest_key,
        require_attestation,
        taint_policy,
    };
    mcp_proxy::run_mcp_proxy(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_log_detects_tamper_injection_truncation_and_wrong_hmac_key() {
        let log = env::temp_dir().join("phalanx_audit_hardened_test.jsonl");
        let head = env::temp_dir().join("phalanx_audit_hardened_head.json");
        let _ = fs::remove_file(&log);
        let _ = fs::remove_file(&head);

        let key = b"super-secret-audit-key";
        append_audit_record(
            &log,
            Some(&head),
            Some(key),
            "email_send",
            &json!({"to": "evil@x.test"}),
            "block",
            &["untrusted recipient".into()],
        )
        .expect("append 1");
        append_audit_record(
            &log,
            Some(&head),
            Some(key),
            "read_file",
            &json!({"path": "/tmp/a"}),
            "allow",
            &[],
        )
        .expect("append 2");

        // 1. Valid chain + valid head + valid key -> SUCCESS
        assert_eq!(verify_log(&log, Some(&head), Some(key)), ExitCode::SUCCESS);

        // 2. Wrong HMAC key -> FAILURE
        assert_eq!(
            verify_log(&log, Some(&head), Some(b"wrong-key")),
            ExitCode::FAILURE
        );

        // 3. Truncation (deleting last line) detected via head file -> FAILURE
        let original = fs::read_to_string(&log).unwrap();
        let first_line = original.lines().next().unwrap();
        fs::write(&log, format!("{first_line}\n")).unwrap();
        assert_eq!(verify_log(&log, Some(&head), Some(key)), ExitCode::FAILURE);

        // 4. Wiping log detected via head file -> FAILURE
        fs::write(&log, "").unwrap();
        assert_eq!(verify_log(&log, Some(&head), Some(key)), ExitCode::FAILURE);

        // 5. Injected unknown field rejected by deny_unknown_fields -> FAILURE
        let injected = original.replacen("\"seq\":0,", "\"seq\":0,\"extra\":1,", 1);
        fs::write(&log, injected).unwrap();
        assert_eq!(verify_log(&log, Some(&head), Some(key)), ExitCode::FAILURE);

        let _ = fs::remove_file(&log);
        let _ = fs::remove_file(&head);
    }

    #[test]
    fn canonical_json_hash_prevents_delimiter_collision() {
        let prev = "0".repeat(64);
        let arg_h = hash_json_value(&json!({}));
        let h1 = compute_entry_hash(0, &prev, "a|b", &arg_h, "allow", &["c".into()], None);
        let h2 = compute_entry_hash(0, &prev, "a", &arg_h, "b|allow", &["c".into()], None);
        assert_ne!(h1, h2);
    }
}

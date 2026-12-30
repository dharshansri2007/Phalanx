use phalanx_guard::intent::IntentGrant;
use phalanx_guard::manifest::ToolManifest;
use phalanx_guard::{
    evaluate_with_policy, ContextChunk, Decision, GuardReport, SourceKind, ToolCall,
    ToolDefinition, ToolPinRegistry, TrustLevel,
};
use phalanx_norm::{normalize, NormalizedText};
use phalanx_signals::{analyze_text, check_urls_for_high_entropy, Signal, SignalReport};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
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
struct AuditRecord {
    seq: u64,
    prev_hash: String,
    tool: String,
    decision: String,
    reasons: Vec<String>,
    entry_hash: String,
}

// --- Strict JSON event wire structs (fail closed on typos or missing core fields) ---

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InputChunk {
    #[serde(default)]
    source: String,
    trust: String,
    content: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PriorSession {
    #[serde(default)]
    session_id: Option<String>,
    context: Vec<InputChunk>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposedCall {
    tool: String,
    args: Value,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    schema: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionEvent {
    user_instruction: String,
    context: Vec<InputChunk>,
    proposed_call: ProposedCall,
    #[serde(default)]
    memory: Vec<InputChunk>,
    #[serde(default)]
    prior_sessions: Vec<PriorSession>,
    #[serde(default)]
    grants: Vec<IntentGrant>,
    #[serde(default)]
    tool_definitions: Vec<ToolDefinition>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    allowed_responses: Option<Vec<String>>,
    #[serde(default)]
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

    match cmd {
        "screen" => run_screen(),
        "guard" => run_guard(&args[1..]),
        "pin-tool" => run_pin_tool(&args[1..]),
        "verify-log" => {
            let Some(path) = args.get(1) else {
                eprintln!("error: verify-log requires a file path");
                return ExitCode::from(2);
            };
            run_verify_log(path)
        }
        "check-action" => run_check_action(&args[1..]),
        "check-text" => run_check_text(&args[1..]),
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
        "phalanx v2 — keyless prompt-injection & tool-call guard\n\
         \n\
         USAGE:\n\
           phalanx screen                                                                   Normalize & emit Layer 2 signals from stdin\n\
           phalanx guard [--manifest <f>] [--pins <f>] [--audit-log <f>]                    Evaluate {{chunks, call}} JSON from stdin\n\
           phalanx pin-tool --pins <f> --name <tool> --description <text> [--schema <json>] Pin a tool definition hash to disk\n\
           phalanx verify-log <file>                                                        Verify SHA-256 hash chain of an audit log\n\
           phalanx check-action --input <in> --output <o> [--manifest <f>] [--pins <f>]     Evaluate a tool-call event JSON file\n\
           phalanx check-text   --input <in> --output <o>                                   Screen a text payload file"
    );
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
    if !event.user_instruction.trim().is_empty() {
        chunks.push(ContextChunk {
            source: SourceKind::UserPrompt,
            trust: TrustLevel::Trusted,
            content: event.user_instruction,
        });
    }
    for c in event.context {
        chunks.push(ContextChunk {
            source: map_source(&c.source),
            trust: map_trust(&c.trust),
            content: c.content,
        });
    }
    for m in event.memory {
        chunks.push(ContextChunk {
            source: SourceKind::Memory,
            trust: map_trust(&m.trust),
            content: m.content,
        });
    }
    for session in event.prior_sessions {
        let _ = &session.session_id;
        for c in session.context {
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

    let report = evaluate_with_policy(
        &chunks,
        &call,
        pins.as_ref(),
        manifest.as_ref(),
        &event.grants,
        &event.tool_definitions,
    );
    let decision = match report.decision {
        Decision::Allow => "allow",
        Decision::Ask => "ask",
        Decision::Block => "block",
    };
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
    let audit_log = parse_flag(args, "--audit-log");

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

    let guard = evaluate_with_policy(
        &input.chunks,
        &input.call,
        pins.as_ref(),
        manifest.as_ref(),
        &input.grants,
        &input.tool_definitions,
    );
    let context_signals: Vec<SignalReport> = input
        .chunks
        .iter()
        .map(|c| analyze_text(&c.content))
        .collect();
    let args_text = input.call.arguments.to_string();
    let url_signals = check_urls_for_high_entropy(&args_text);

    if let Some(ref path) = audit_log {
        if let Err(e) = append_audit_record(
            Path::new(path),
            &input.call.name,
            &format!("{:?}", guard.decision).to_ascii_lowercase(),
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

fn compute_entry_hash(
    seq: u64,
    prev_hash: &str,
    tool: &str,
    decision: &str,
    reasons: &[String],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seq.to_le_bytes());
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(tool.as_bytes());
    hasher.update(b"|");
    hasher.update(decision.as_bytes());
    for r in reasons {
        hasher.update(b"|");
        hasher.update(r.as_bytes());
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn append_audit_record(
    path: &Path,
    tool: &str,
    decision: &str,
    reasons: &[String],
) -> io::Result<()> {
    let (seq, prev_hash) = if path.exists() {
        let file = File::open(path)?;
        let mut last: Option<AuditRecord> = None;
        for line in BufReader::new(file).lines() {
            let line = line?;
            if !line.trim().is_empty() {
                last = serde_json::from_str(&line)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            }
        }
        match last {
            Some(rec) => (rec.seq + 1, rec.entry_hash),
            None => (0, "0".repeat(64)),
        }
    } else {
        (0, "0".repeat(64))
    };

    let entry_hash = compute_entry_hash(seq, &prev_hash, tool, decision, reasons);
    let record = AuditRecord {
        seq,
        prev_hash,
        tool: tool.to_string(),
        decision: decision.to_string(),
        reasons: reasons.to_vec(),
        entry_hash,
    };

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(
        file,
        "{}",
        serde_json::to_string(&record).map_err(io::Error::other)?
    )?;
    Ok(())
}

fn run_verify_log(path: &str) -> ExitCode {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error opening {path}: {e}");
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
                eprintln!("corrupt JSON at line {}: {e}", line_no + 1);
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
            &rec.decision,
            &rec.reasons,
        );
        if recomputed != rec.entry_hash {
            eprintln!("hash mismatch at seq {} (line {})", rec.seq, line_no + 1);
            return ExitCode::FAILURE;
        }
        expected_prev = rec.entry_hash;
        expected_seq += 1;
    }

    println!("ok: verified {expected_seq} hash-chained audit record(s)");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chain_roundtrip_and_tamper_detection() {
        let dir = env::temp_dir().join("phalanx_audit_test.jsonl");
        let _ = std::fs::remove_file(&dir);

        append_audit_record(&dir, "send_email", "block", &["untrusted recipient".into()])
            .expect("append 1");
        append_audit_record(&dir, "read_file", "allow", &[]).expect("append 2");

        assert_eq!(run_verify_log(dir.to_str().unwrap()), ExitCode::SUCCESS);

        let tampered = std::fs::read_to_string(&dir)
            .unwrap()
            .replace("block", "allow");
        std::fs::write(&dir, tampered).unwrap();
        assert_eq!(run_verify_log(dir.to_str().unwrap()), ExitCode::FAILURE);

        let _ = std::fs::remove_file(&dir);
    }
}

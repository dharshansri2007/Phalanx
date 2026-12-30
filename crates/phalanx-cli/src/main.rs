use phalanx_guard::{evaluate, ContextChunk, GuardReport, ToolCall};
use phalanx_norm::{normalize, NormalizedText};
use phalanx_signals::{analyze_text, check_urls_for_high_entropy, Signal, SignalReport};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::ExitCode;

#[derive(Debug, Deserialize)]
struct GuardInput {
    chunks: Vec<ContextChunk>,
    call: ToolCall,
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

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return ExitCode::from(2);
    };

    match cmd {
        "screen" => run_screen(),
        "guard" => {
            let log_path = parse_flag(&args[1..], "--audit-log");
            run_guard(log_path.as_deref())
        }
        "verify-log" => {
            let Some(path) = args.get(1) else {
                eprintln!("error: verify-log requires a file path");
                return ExitCode::from(2);
            };
            run_verify_log(path)
        }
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
           phalanx screen                       Read text from stdin, normalize & emit signals JSON\n\
           phalanx guard [--audit-log <file>]   Read {{chunks, call}} JSON from stdin, emit verdict JSON\n\
           phalanx verify-log <file>            Verify SHA-256 hash chain of an audit log"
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

fn run_guard(audit_log: Option<&str>) -> ExitCode {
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

    // Layer 4 makes its decision independently (no score averaging).
    let guard = evaluate(&input.chunks, &input.call, None);

    // Layer 2 runs as logged telemetry & URL entropy warnings only.
    let context_signals: Vec<SignalReport> = input
        .chunks
        .iter()
        .map(|c| analyze_text(&c.content))
        .collect();
    let args_text = input.call.arguments.to_string();
    let url_signals = check_urls_for_high_entropy(&args_text);

    if let Some(path) = audit_log {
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

        // Tamper with a single byte and confirm verification fails.
        let tampered = std::fs::read_to_string(&dir)
            .unwrap()
            .replace("block", "allow");
        std::fs::write(&dir, tampered).unwrap();
        assert_eq!(run_verify_log(dir.to_str().unwrap()), ExitCode::FAILURE);

        let _ = std::fs::remove_file(&dir);
    }
}

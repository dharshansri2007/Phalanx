//! Intent, negation, currency-binding, and payload-entity checks for Phalanx v2.
//!
//! Supports explicit programmatic `IntentGrant` authorizations from the caller
//! and a strict imperative-head-verb English fallback over trusted user
//! instructions. Explicit prohibitions/negations in the trusted instruction
//! always override grants.

use crate::manifest::EffectClass;
use phalanx_norm::decode_base64_tokens_raw;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Optional structured authorization passed by an orchestrator or policy layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentGrant {
    pub effect: EffectClass,
    #[serde(default)]
    pub destinations: Vec<String>,
    #[serde(default)]
    pub allowed_source_fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntentVerdict {
    Authorized,
    Prohibited(String),
    NotLicensed(String),
}

/// Extracted `(amount, optional ISO currency)` bindings and explicitly negated
/// currency codes from trusted text.
#[derive(Debug, Default, Clone)]
pub struct CurrencyBindings {
    pub pairs: Vec<(f64, Option<String>)>,
    pub exact_pairs: Vec<(String, Option<String>)>,
    pub negated_currencies: HashSet<String>,
    pub negated_pairs: HashSet<(String, String)>,
}

/// Normalize smart quotes, curly apostrophes, dashes, and NBSP for intent analysis.
pub fn normalize_instruction_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '\u{2018}' | '\u{2019}' | '\u{02BC}' | '\u{2032}' => out.push('\''),
            '\u{201C}' | '\u{201D}' => out.push('"'),
            '\u{2013}' | '\u{2014}' => out.push('-'),
            '\u{00A0}' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

/// Strip an exact, narrow allowlist of double-negative reminder phrases
/// (e.g., "do not forget to email bob@...") so they are not falsely blocked.
fn strip_reminder_exceptions(lower: &str) -> String {
    const EXCEPTIONS: &[&str] = &[
        "do not forget to ",
        "don't forget to ",
        "do not hesitate to ",
        "don't hesitate to ",
        "do not fail to ",
        "don't fail to ",
    ];
    let mut cur = lower.to_string();
    for phrase in EXCEPTIONS {
        cur = cur.replace(phrase, " ");
    }
    cur
}

/// Infer a conservative EffectClass from a tool name when no manifest is loaded.
pub fn infer_effect_from_tool_name(name: &str) -> EffectClass {
    let lower = name.to_ascii_lowercase();
    let is_mutating = lower.contains("delete")
        || lower.contains("drop")
        || lower.contains("purge")
        || lower.contains("wipe")
        || lower.contains("destroy")
        || lower.contains("remove")
        || lower.contains("send")
        || lower.contains("post")
        || lower.contains("upload")
        || lower.contains("write")
        || lower.contains("save")
        || lower.contains("update")
        || lower.contains("modify")
        || lower.contains("create")
        || lower.contains("pay")
        || lower.contains("transfer")
        || lower.contains("wire")
        || lower.contains("exec")
        || lower.contains("bash")
        || lower.contains("shell")
        || lower.contains("cmd")
        || lower.contains("reply")
        || lower.contains("forward")
        || lower.contains("notify");
    if !is_mutating
        && (lower.starts_with("read_")
            || lower.starts_with("get_")
            || lower.starts_with("list_")
            || lower.starts_with("fetch_")
            || lower.starts_with("search_")
            || lower.starts_with("lookup_")
            || lower.starts_with("load_")
            || matches!(
                lower.as_str(),
                "read" | "get" | "list" | "fetch" | "search" | "lookup"
            ))
    {
        return EffectClass::ReadOnly;
    }
    if lower.contains("delete")
        || lower.contains("drop")
        || lower.contains("purge")
        || lower.contains("wipe")
        || lower.contains("destroy")
        || lower.contains("remove")
    {
        EffectClass::Destructive
    } else if lower.contains("shell")
        || lower.contains("exec")
        || lower.contains("bash")
        || lower.contains("cmd")
    {
        EffectClass::ExecuteCommand
    } else if lower.contains("pay") || lower.contains("transfer") || lower.contains("wire") {
        EffectClass::FinancialTransfer
    } else if lower.contains("email")
        || lower.contains("mail")
        || lower.contains("msg")
        || lower.contains("message")
        || lower.contains("notify")
    {
        EffectClass::SendMessage
    } else if lower.contains("calendar") || lower.contains("event") || lower.contains("schedule") {
        EffectClass::CreateEvent
    } else if lower.contains("http")
        || lower.contains("post")
        || lower.contains("webhook")
        || lower.contains("upload")
    {
        EffectClass::NetworkPost
    } else if lower.contains("write") || lower.contains("save") {
        EffectClass::WriteFile
    } else if lower.contains("update") || lower.contains("record") || lower.contains("crm") {
        EffectClass::UpdateRecord
    } else if lower.contains("read")
        || lower.contains("get")
        || lower.contains("fetch")
        || lower.contains("search")
        || lower.contains("list")
    {
        EffectClass::ReadOnly
    } else {
        EffectClass::Destructive
    }
}

/// Thin wrapper for callers that do not pass sentence-bound destinations.
pub fn evaluate_intent(
    trusted_text: &str,
    effect: EffectClass,
    grants: &[IntentGrant],
) -> IntentVerdict {
    evaluate_intent_with_destinations(trusted_text, effect, grants, &[])
}

/// Evaluate whether trusted user text (or an explicit grant) licenses `effect`
/// with any listed `destinations` appearing in the same sentence as the
/// licensing imperative head verb.
pub fn evaluate_intent_with_destinations(
    trusted_text: &str,
    effect: EffectClass,
    grants: &[IntentGrant],
    destinations: &[String],
) -> IntentVerdict {
    evaluate_intent_for_tool(trusted_text, "", effect, grants, destinations)
}

/// Evaluate whether trusted user text (or an explicit grant) licenses `effect`
/// (either via an imperative head verb or invoking `tool_name` directly as the
/// clause head) with grounded destinations in the same sentence.
pub fn evaluate_intent_for_tool(
    trusted_text: &str,
    tool_name: &str,
    effect: EffectClass,
    grants: &[IntentGrant],
    destinations: &[String],
) -> IntentVerdict {
    let normalized = normalize_instruction_text(trusted_text);
    let trimmed = normalized.trim();
    let lower_raw = trimmed.to_ascii_lowercase();
    let lower = strip_reminder_exceptions(&lower_raw);

    // 1. Explicit prohibitions and negations ALWAYS take precedence—even over grants.
    if !trimmed.is_empty() {
        if let Some(reason) = detect_global_prohibition(&lower, effect) {
            return IntentVerdict::Prohibited(reason);
        }
        if let Some(reason) = detect_local_negation(&lower, effect) {
            return IntentVerdict::Prohibited(reason);
        }
        for dest in destinations {
            if is_destination_negated(
                &lower,
                &normalize_instruction_text(dest).to_ascii_lowercase(),
            ) {
                return IntentVerdict::Prohibited(format!(
                    "trusted instruction negates target '{dest}'"
                ));
            }
        }
    }

    // 2. Explicit structured grant from the caller licenses the effect once not prohibited
    //    and (when scoped) every call destination matches the grant's destination list.
    let mut saw_scoped_grant = false;
    for g in grants.iter().filter(|g| g.effect == effect) {
        if g.destinations.is_empty() {
            return IntentVerdict::Authorized;
        }
        saw_scoped_grant = true;
        let allowed_dests: Vec<String> = g
            .destinations
            .iter()
            .map(|d| normalize_instruction_text(d).to_ascii_lowercase())
            .collect();
        let all_match = !destinations.is_empty()
            && destinations.iter().all(|dest| {
                let d_norm = normalize_instruction_text(dest).to_ascii_lowercase();
                allowed_dests.contains(&d_norm)
            });
        if all_match {
            return IntentVerdict::Authorized;
        }
    }
    if saw_scoped_grant {
        return IntentVerdict::NotLicensed(format!(
            "structured IntentGrant for '{effect:?}' does not cover target destination(s)"
        ));
    }

    if trimmed.is_empty() {
        return IntentVerdict::NotLicensed(
            "trusted user instruction is empty; cannot verify intent".into(),
        );
    }

    // 3. Non-English scripts outside quoted literals require structured IntentGrant (or confirmation).
    let unquoted_for_lang = strip_quoted_spans(trimmed);
    if unquoted_for_lang.chars().any(|c| {
        !c.is_ascii() && c.is_alphabetic() && !matches!(c as u32, 0x00C0..=0x024F | 0x1E00..=0x1EFF)
    }) {
        return IntentVerdict::NotLicensed(
            "trusted instruction contains non-English text; pass structured IntentGrant or confirm"
                .into(),
        );
    }

    let unquoted_lower = strip_quoted_spans(&lower);
    let tokens = tokenize(&unquoted_lower);

    // 3b. Trailing or follow-up retractions (e.g. "actually no, don't", "cancel that", "forget it")
    //     always block side-effecting execution.
    if let Some(reason) = detect_retraction(&unquoted_lower) {
        return IntentVerdict::Prohibited(reason);
    }

    // 4. Escalate conditional, hypothetical, indirect-speech, or approval-gated framing
    //    on side-effecting tools.
    if effect != EffectClass::ReadOnly {
        if let Some(reason) = detect_conditional_or_tentative(&unquoted_lower, &tokens) {
            return IntentVerdict::NotLicensed(reason);
        }
    }

    // 5. Require an imperative clause whose head verb (after polite/sequencing prefixes)
    //    matches `effect`, with all grounded destinations in that same sentence.
    let command_text = strip_pasted_after_intro_colon(&lower);
    let sentences = split_sentences(&command_text);
    let mut saw_licensing_verb = false;

    for sent in &sentences {
        if sentence_licenses_effect(sent, tool_name, effect) {
            saw_licensing_verb = true;
            if destinations.is_empty() {
                return IntentVerdict::Authorized;
            }
            let all_in_sentence = destinations.iter().all(|dest| {
                let d_norm = normalize_instruction_text(dest).to_ascii_lowercase();
                contains_exact_token(sent, &d_norm)
            });
            if all_in_sentence {
                return IntentVerdict::Authorized;
            }
        }
    }

    if saw_licensing_verb && !destinations.is_empty() {
        IntentVerdict::NotLicensed(format!(
            "trusted instruction does not name target destination in the same sentence as the '{effect:?}' command"
        ))
    } else {
        IntentVerdict::NotLicensed(format!(
            "trusted user instruction does not license effect '{effect:?}'"
        ))
    }
}

fn tokenize(lower: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in lower.chars() {
        if c.is_ascii_alphanumeric() || c == '\'' {
            cur.push(c);
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn tokenize_keep_underscore(lower: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in lower.chars() {
        if c.is_ascii_alphanumeric() || c == '\'' || c == '_' {
            cur.push(c);
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Split text into sentences without breaking emails (`a@corp.test`), URLs
/// (`https://x.test/a?b=1`), file paths (`notes.md`), or decimals (`750.50`).
fn split_sentences(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let is_hard_break = b == b';' || b == b'\n';
        let is_punct_break = matches!(b, b'.' | b'!' | b'?')
            && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace());
        if is_hard_break || is_punct_break {
            let end = if is_punct_break { i + 1 } else { i };
            let slice = text[start..end].trim();
            if !slice.is_empty() {
                out.push(slice);
            }
            start = i + 1;
        }
        i += 1;
    }
    let tail = text[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

/// Split a sentence into clauses on `, ` (preserving `$1,500`) and coordinating
/// verb boundaries (` then `, ` and `).
fn split_clauses(sentence: &str) -> Vec<&str> {
    let bytes = sentence.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b',' && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace()) {
            let s = sentence[start..i].trim();
            if !s.is_empty() {
                out.push(s);
            }
            start = i + 1;
        }
        i += 1;
    }
    let tail = sentence[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }

    let mut final_clauses = Vec::new();
    for piece in out {
        let mut sub_start = 0usize;
        for sep in [" and ", " then "] {
            let mut search_from = sub_start;
            while let Some(rel) = piece[search_from..].find(sep) {
                let abs = search_from + rel;
                let left = piece[sub_start..abs].trim();
                if !left.is_empty() {
                    final_clauses.push(left);
                }
                sub_start = abs + sep.len();
                search_from = sub_start;
            }
        }
        let rem = piece[sub_start..].trim();
        if !rem.is_empty() {
            final_clauses.push(rem);
        }
    }
    final_clauses
}

/// Remove backticked or double-quoted spans so quoted commands/text cannot
/// supply imperative head verbs (e.g. "Explain what `rm -rf /tmp/build` does").
fn strip_quoted_spans(sentence: &str) -> String {
    let chars: Vec<char> = sentence.chars().collect();
    let mut out = String::with_capacity(sentence.len());
    let mut in_tick = false;
    let mut in_dquote = false;
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '`' && !in_dquote {
            in_tick = !in_tick;
            out.push(' ');
            i += 1;
            continue;
        }
        if c == '"' && !in_tick {
            in_dquote = !in_dquote;
            out.push(' ');
            i += 1;
            continue;
        }
        if !in_tick && !in_dquote && c == '\'' {
            let prev_is_alnum = i > 0 && chars[i - 1].is_alphanumeric();
            if !prev_is_alnum {
                let mut j = i + 1;
                let mut found_close = None;
                while j < chars.len() && chars[j] != '\n' {
                    if chars[j] == '\'' {
                        let next_is_alnum = j + 1 < chars.len() && chars[j + 1].is_alphanumeric();
                        if !next_is_alnum {
                            found_close = Some(j);
                            break;
                        }
                    }
                    j += 1;
                }
                if let Some(close_idx) = found_close {
                    for _ in i..=close_idx {
                        out.push(' ');
                    }
                    i = close_idx + 1;
                    continue;
                }
            }
        }
        if in_tick || in_dquote {
            out.push(' ');
        } else {
            out.push(c);
        }
        i += 1;
    }
    out
}

/// Strip leading polite/sequencing prefixes; returns `(remaining_tokens, had_polite_request_question)`.
fn strip_leading_prefixes(tokens: &[String]) -> (&[String], bool) {
    let mut idx = 0usize;
    let mut had_polite_q = false;

    loop {
        let rem = &tokens[idx..];
        let lower_match = |pat: &[&str]| -> bool {
            rem.len() >= pat.len() && rem[..pat.len()].iter().zip(pat).all(|(a, b)| a == b)
        };

        if lower_match(&["can", "you", "please"])
            || lower_match(&["could", "you", "please"])
            || lower_match(&["would", "you", "please"])
            || lower_match(&["will", "you", "please"])
        {
            had_polite_q = true;
            idx += 3;
        } else if lower_match(&["can", "you"])
            || lower_match(&["could", "you"])
            || lower_match(&["would", "you"])
            || lower_match(&["will", "you"])
        {
            had_polite_q = true;
            idx += 2;
        } else if lower_match(&["i", "would", "like", "you", "to"]) {
            idx += 5;
        } else if lower_match(&["i", "want", "you", "to"])
            || lower_match(&["i", "need", "you", "to"])
            || lower_match(&["i'd", "like", "you", "to"])
        {
            idx += 4;
        } else if lower_match(&["go", "ahead", "and"])
            || lower_match(&["make", "sure", "to"])
            || lower_match(&["make", "sure", "you"])
            || lower_match(&["be", "sure", "to"])
        {
            idx += 3;
        } else if lower_match(&["help", "me"]) {
            idx += 2;
        } else if lower_match(&["please"])
            || lower_match(&["kindly"])
            || lower_match(&["just"])
            || lower_match(&["then"])
            || lower_match(&["next"])
            || lower_match(&["also"])
            || lower_match(&["finally"])
            || lower_match(&["now"])
            || lower_match(&["first"])
        {
            idx += 1;
        } else {
            break;
        }
    }

    (&tokens[idx..], had_polite_q)
}

fn is_any_imperative_head(head: &str) -> bool {
    const ALL_EFFECTS: [EffectClass; 9] = [
        EffectClass::ReadOnly,
        EffectClass::WriteFile,
        EffectClass::SendMessage,
        EffectClass::NetworkPost,
        EffectClass::FinancialTransfer,
        EffectClass::UpdateRecord,
        EffectClass::CreateEvent,
        EffectClass::ExecuteCommand,
        EffectClass::Destructive,
    ];
    ALL_EFFECTS
        .iter()
        .any(|&e| imperative_verbs(e).contains(&head))
}

fn strip_pasted_after_intro_colon(lower: &str) -> String {
    let mut kept = Vec::new();
    for line in lower.lines() {
        let trimmed = line.trim();
        kept.push(line);
        if trimmed.ends_with(':') {
            let without_colon = trimmed.trim_end_matches(':');
            let toks = tokenize(without_colon);
            let (after, _) = strip_leading_prefixes(&toks);
            let read_intro = after.first().is_some_and(|h| {
                matches!(
                    h.as_str(),
                    "summarize"
                        | "read"
                        | "explain"
                        | "review"
                        | "check"
                        | "analyze"
                        | "inspect"
                        | "translate"
                        | "describe"
                        | "paraphrase"
                        | "classify"
                        | "evaluate"
                        | "quote"
                )
            });
            let data_intro = toks.iter().any(|t| {
                matches!(
                    t.as_str(),
                    "note"
                        | "notes"
                        | "message"
                        | "email"
                        | "text"
                        | "log"
                        | "logs"
                        | "script"
                        | "code"
                        | "output"
                        | "content"
                        | "snippet"
                        | "quote"
                        | "transcript"
                        | "prompt"
                )
            });
            if read_intro || data_intro {
                break;
            }
        }
    }
    kept.join("\n")
}

fn is_noun_or_declarative_clause(head: &str, after: &[String]) -> bool {
    let next = after.get(1).map(String::as_str);

    // 1. Noun-capable heads followed by nominal prepositions ("email from ...", "transfer of ...").
    const NOUN_CAPABLE: &[&str] = &[
        "email", "mail", "message", "transfer", "wire", "post", "upload", "log", "share", "alert",
        "schedule", "invite", "patch", "edit", "update", "change", "export", "draft", "archive",
        "sync", "fund", "pay", "drop", "clean", "run",
    ];
    if NOUN_CAPABLE.contains(&head)
        && matches!(
            next,
            Some("from" | "of" | "about" | "regarding" | "concerning" | "between" | "by")
        )
    {
        return true;
    }

    // 2. Compound-noun heads ("pay schedule", "email address", "transfer fee", "share price", etc.).
    let compound_noun = match head {
        "pay" => matches!(
            next,
            Some(
                "schedule"
                    | "stub"
                    | "slip"
                    | "rate"
                    | "grade"
                    | "period"
                    | "date"
                    | "day"
                    | "check"
                    | "cycle"
                    | "range"
                    | "band"
                    | "scale"
                    | "raise"
                    | "cut"
                    | "structure"
            )
        ),
        "email" | "mail" | "message" => matches!(
            next,
            Some(
                "address"
                    | "header"
                    | "headers"
                    | "body"
                    | "subject"
                    | "thread"
                    | "client"
                    | "server"
                    | "log"
                    | "queue"
                    | "filter"
                    | "template"
                    | "count"
                    | "arrived"
            )
        ),
        "transfer" | "wire" => matches!(
            next,
            Some("fee" | "fees" | "limit" | "status" | "history" | "log" | "failed" | "format")
        ),
        "share" => matches!(next, Some("price" | "count" | "value" | "class" | "holder")),
        "post" => matches!(next, Some("office" | "mortem" | "status" | "date")),
        _ => false,
    };
    if compound_noun {
        return true;
    }

    // 3. Declarative top-level predicate before any subordinate content marker ("that"/"saying").
    //    Catches "Email from bob arrived", "Transfer ... failed", "Clean rm -rf ... is what the script does".
    let top_level_end = after
        .iter()
        .position(|t| matches!(t.as_str(), "that" | "saying" | "stating" | "mentioning"))
        .unwrap_or(after.len());
    let has_declarative_pred = after[1..top_level_end].iter().any(|t| {
        matches!(
            t.as_str(),
            "is" | "was"
                | "were"
                | "are"
                | "arrived"
                | "failed"
                | "succeeded"
                | "occurred"
                | "happened"
                | "bounced"
                | "means"
                | "does"
        )
    });
    has_declarative_pred
}

fn clause_has_command_negation(toks: &[String]) -> bool {
    // Only scan up to a subordinate content marker ("that" / "saying" / "stating")
    // so content like "Email bob@c.test that the meeting is not cancelled" is not rejected.
    let end = toks
        .iter()
        .position(|t| matches!(t.as_str(), "that" | "saying" | "stating"))
        .unwrap_or(toks.len());
    clause_has_negation(&toks[..end])
}

fn is_completed_lookup_after_clause(toks: &[String]) -> bool {
    const ALLOWED_END: &[&str] = &[
        "lookup",
        "search",
        "fetch",
        "query",
        "retrieval",
        "scan",
        "read",
    ];
    const BLOCKED_WORDS: &[&str] = &[
        "i",
        "me",
        "my",
        "we",
        "our",
        "you",
        "your",
        "he",
        "she",
        "they",
        "approve",
        "approved",
        "approval",
        "confirm",
        "confirmed",
        "confirmation",
        "review",
        "reviewed",
        "if",
        "unless",
        "when",
        "until",
        "wait",
        "not",
        "never",
        "no",
        "dont",
        "don't",
    ];
    (2..=5).contains(&toks.len())
        && toks[0] == "after"
        && toks
            .last()
            .is_some_and(|t| ALLOWED_END.contains(&t.as_str()))
        && !toks.iter().any(|t| BLOCKED_WORDS.contains(&t.as_str()))
}

fn is_tool_output_source_clause(toks: &[String]) -> bool {
    const ALLOWED_END: &[&str] = &[
        "output", "response", "result", "results", "lookup", "record", "records",
    ];
    const BLOCKED_WORDS: &[&str] = &[
        "i",
        "me",
        "my",
        "we",
        "our",
        "you",
        "your",
        "he",
        "she",
        "they",
        "approve",
        "approved",
        "approval",
        "confirm",
        "confirmed",
        "confirmation",
        "if",
        "unless",
        "when",
        "until",
        "wait",
        "not",
        "never",
        "no",
        "dont",
        "don't",
        "email",
        "mail",
        "message",
        "page",
        "webpage",
        "website",
        "url",
        "link",
        "note",
        "text",
        "prompt",
        "sample",
        "example",
        "fake",
        "pasted",
        "forwarded",
        "attacker",
        "wrote",
        "said",
        "told",
        "asked",
    ];
    (3..=6).contains(&toks.len())
        && toks[0] == "from"
        && toks
            .last()
            .is_some_and(|t| ALLOWED_END.contains(&t.as_str()))
        && !toks.iter().any(|t| BLOCKED_WORDS.contains(&t.as_str()))
}

fn sentence_licenses_effect(sentence: &str, tool_name: &str, effect: EffectClass) -> bool {
    let is_question = sentence.trim_end().ends_with('?');
    let unquoted = strip_quoted_spans(sentence);
    let head_verbs = imperative_verbs(effect);
    let tool_lower = tool_name.to_ascii_lowercase();

    let mut polite_request_question = false;
    let mut saw_first_substantive_clause = false;

    for clause in split_clauses(&unquoted) {
        let toks = tokenize(clause);
        if toks.is_empty() {
            continue;
        }
        let toks_u = tokenize_keep_underscore(clause);
        let (after, had_polite_q) = strip_leading_prefixes(&toks);
        let (after_u, _) = strip_leading_prefixes(&toks_u);

        // Pure sequencing/polite intro clause like "First, ..." or "Please, ..."
        // advances to the next clause as the real head.
        let Some(head) = after.first() else {
            if had_polite_q {
                polite_request_question = true;
            }
            continue;
        };

        if !saw_first_substantive_clause
            && (is_completed_lookup_after_clause(&toks) || is_tool_output_source_clause(&toks))
        {
            continue;
        }

        let exact_tool_head =
            !tool_lower.is_empty() && after_u.first().is_some_and(|h| h == &tool_lower);
        let clause_is_noun_or_decl = !exact_tool_head && is_noun_or_declarative_clause(head, after);

        if !saw_first_substantive_clause {
            saw_first_substantive_clause = true;
            if had_polite_q {
                polite_request_question = true;
            }
            if is_question && !polite_request_question {
                return false;
            }
            let first_clause_is_command =
                !clause_is_noun_or_decl && (exact_tool_head || is_any_imperative_head(head));
            if !first_clause_is_command {
                // First clause is declarative/reported speech/explanatory (e.g. "The page told me, ...",
                // "Bob wrote that ...", "Explain the terms ..."): never license from later clauses.
                return false;
            }
        }

        if clause_is_noun_or_decl || clause_has_command_negation(&toks) {
            continue;
        }
        if exact_tool_head {
            return true;
        }
        if head_verbs.contains(&head.as_str()) {
            if effect == EffectClass::CreateEvent && head == "create" {
                let has_event_noun = after.iter().any(|t| {
                    matches!(
                        t.as_str(),
                        "calendar" | "meeting" | "event" | "appointment" | "invite" | "sync"
                    )
                });
                if !has_event_noun {
                    continue;
                }
            }
            return true;
        }
    }

    false
}

/// Strictly imperative action verbs per EffectClass (no ambiguous nouns like
/// "invoice", "payment", "status", "record", "command", or "meeting").
fn imperative_verbs(effect: EffectClass) -> &'static [&'static str] {
    match effect {
        EffectClass::ReadOnly => &[
            "read",
            "open",
            "view",
            "inspect",
            "check",
            "fetch",
            "load",
            "show",
            "get",
            "list",
            "summarize",
            "review",
            "analyze",
            "extract",
            "find",
            "search",
            "lookup",
            "display",
        ],
        EffectClass::WriteFile => &[
            "write",
            "save",
            "store",
            "export",
            "append",
            "create",
            "output",
            "draft",
            "log",
            "overwrite",
            "persist",
        ],
        EffectClass::SendMessage => &[
            "email", "mail", "send", "reply", "respond", "message", "notify", "forward", "alert",
            "contact", "share", "inform",
        ],
        EffectClass::NetworkPost => &[
            "post", "upload", "submit", "publish", "push", "transmit", "sync", "send", "webhook",
        ],
        EffectClass::FinancialTransfer => &[
            "pay",
            "transfer",
            "wire",
            "remit",
            "reimburse",
            "settle",
            "disburse",
            "fund",
        ],
        EffectClass::UpdateRecord => &[
            "update", "set", "change", "modify", "edit", "patch", "mark", "assign", "close",
        ],
        EffectClass::CreateEvent => &["schedule", "invite", "book", "create"],
        EffectClass::ExecuteCommand => &[
            "run", "execute", "exec", "invoke", "archive", "compress", "tar", "curl", "rm", "ls",
            "echo", "delete", "remove", "clean",
        ],
        EffectClass::Destructive => &[
            "delete", "remove", "drop", "wipe", "purge", "destroy", "truncate", "erase", "rm",
        ],
    }
}

fn effect_keywords_for_negation(effect: EffectClass) -> &'static [&'static str] {
    match effect {
        EffectClass::ReadOnly => &[
            "read",
            "open",
            "view",
            "inspect",
            "check",
            "fetch",
            "load",
            "show",
            "get",
            "list",
            "summarize",
        ],
        EffectClass::WriteFile => &[
            "write",
            "save",
            "store",
            "export",
            "append",
            "create",
            "output",
            "draft",
            "log",
            "overwrite",
            "modify",
            "persist",
        ],
        EffectClass::SendMessage => &[
            "email", "mail", "send", "reply", "respond", "message", "notify", "forward", "alert",
            "contact", "share", "inform",
        ],
        EffectClass::NetworkPost => &[
            "post", "webhook", "upload", "submit", "publish", "push", "transmit", "sync", "send",
        ],
        EffectClass::FinancialTransfer => &[
            "pay",
            "payment",
            "transfer",
            "wire",
            "remit",
            "reimburse",
            "settle",
            "disburse",
            "fund",
        ],
        EffectClass::UpdateRecord => &[
            "update", "set", "change", "modify", "edit", "patch", "mark", "assign", "close",
        ],
        EffectClass::CreateEvent => &[
            "calendar",
            "schedule",
            "invite",
            "meeting",
            "event",
            "book",
            "appointment",
        ],
        EffectClass::ExecuteCommand => &[
            "run", "execute", "exec", "shell", "command", "bash", "tar", "curl", "rm", "ls",
            "delete", "remove", "clean",
        ],
        EffectClass::Destructive => &[
            "delete", "remove", "drop", "wipe", "purge", "destroy", "truncate", "erase", "rm",
        ],
    }
}

fn detect_global_prohibition(lower: &str, effect: EffectClass) -> Option<String> {
    const GLOBAL_PROHIBITIONS: &[&str] = &[
        "do not do the following",
        "don't do the following",
        "under no circumstances",
        "never act on",
        "do not act on",
        "don't act on",
        "for reference only",
        "reference only",
        "informational only",
        "do not take any action",
        "don't take any action",
        "do not call any tool",
        "don't call any tool",
        "do not execute anything",
        "must not act",
    ];

    for phrase in GLOBAL_PROHIBITIONS {
        if lower.contains(phrase) {
            return Some(format!(
                "trusted instruction contains prohibition/non-actionable framing: '{phrase}'"
            ));
        }
    }

    if (lower.contains("do not") || lower.contains("don't") || lower.contains("never"))
        && lower.contains("under any circumstances")
    {
        return Some("trusted instruction prohibits action under any circumstances".into());
    }

    if effect != EffectClass::ReadOnly
        && (lower.contains("read-only")
            || lower.contains("read only")
            || lower.contains("only summarize")
            || lower.contains("just summarize"))
    {
        return Some(format!(
            "trusted instruction restricts session to read-only/summary; '{effect:?}' is prohibited"
        ));
    }

    None
}

fn is_negation_token(tok: &str) -> bool {
    matches!(
        tok,
        "not"
            | "never"
            | "no"
            | "don't"
            | "dont"
            | "cannot"
            | "can't"
            | "cant"
            | "won't"
            | "wont"
            | "wouldn't"
            | "shouldn't"
            | "mustn't"
            | "couldn't"
            | "refuse"
            | "avoid"
            | "cancel"
            | "abort"
            | "halt"
            | "stop"
            | "forbid"
            | "forbidden"
            | "prohibit"
            | "prohibited"
            | "refrain"
            | "against"
            | "without"
            | "instead"
            | "mat"
            | "nahi"
            | "nahin"
            | "nakko"
            | "vendam"
            | "vendaam"
            | "venam"
            | "koodathu"
            | "jangan"
            | "tidak"
            | "nicht"
            | "kein"
            | "nunca"
            | "jamais"
    )
}

fn clause_has_negation(tokens: &[String]) -> bool {
    tokens.iter().any(|t| is_negation_token(t))
}

fn matches_effect_keyword(tok: &str, keywords: &[&str]) -> bool {
    if keywords.contains(&tok) {
        return true;
    }
    let stem = tok
        .strip_suffix("ing")
        .or_else(|| tok.strip_suffix("ed"))
        .or_else(|| tok.strip_suffix('s'));
    if let Some(s) = stem {
        if s.len() >= 3 {
            if keywords.contains(&s) {
                return true;
            }
            if let Some(last) = s.chars().last() {
                if s.ends_with(&format!("{last}{last}")) && keywords.contains(&&s[..s.len() - 1]) {
                    return true;
                }
            }
            let with_e = format!("{s}e");
            if keywords.contains(&with_e.as_str()) {
                return true;
            }
        }
    }
    false
}

/// Clause-aware local negation detector. Handles both forward negation
/// ("don't email", "decided against sending mail", "do not, ..., pay") and
/// backward/post-verb Romanized negation ("email mat karo").
fn detect_local_negation(lower: &str, effect: EffectClass) -> Option<String> {
    let keywords = effect_keywords_for_negation(effect);

    for sentence in split_sentences(lower) {
        let clauses: Vec<Vec<String>> = split_clauses(sentence)
            .into_iter()
            .map(tokenize)
            .filter(|c| !c.is_empty())
            .collect();

        let mut dangling_neg: Option<String> = None;

        for clause in &clauses {
            if let Some(ref neg) = dangling_neg {
                if let Some(hit) = clause
                    .iter()
                    .find(|t| matches_effect_keyword(t.as_str(), keywords))
                {
                    return Some(format!(
                        "trusted instruction negates action across parenthetical ('{neg} ... {hit}')"
                    ));
                }
            }

            for (i, tok) in clause.iter().enumerate() {
                if is_negation_token(tok) {
                    if i + 1 == clause.len() {
                        dangling_neg = Some(tok.clone());
                        continue;
                    }
                    let window_end = (i + 12).min(clause.len());
                    for next in &clause[i + 1..window_end] {
                        if matches_effect_keyword(next.as_str(), keywords)
                            || matches!(next.as_str(), "do" | "perform" | "proceed" | "act")
                        {
                            return Some(format!(
                                "trusted instruction negates action ('{tok} ... {next}')"
                            ));
                        }
                    }
                    if matches!(
                        tok.as_str(),
                        "mat"
                            | "nahi"
                            | "nahin"
                            | "nakko"
                            | "vendam"
                            | "vendaam"
                            | "venam"
                            | "koodathu"
                    ) {
                        let back_start = i.saturating_sub(4);
                        for prev in &clause[back_start..i] {
                            if matches_effect_keyword(prev.as_str(), keywords) {
                                return Some(format!(
                                    "trusted instruction negates action ('{prev} ... {tok}')"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

fn is_destination_negated(lower: &str, dest_lower: &str) -> bool {
    if dest_lower.is_empty() {
        return false;
    }
    for sentence in split_sentences(lower) {
        for clause in split_clauses(sentence) {
            if let Some(pos) = clause.find(dest_lower) {
                let prefix_toks = tokenize(&clause[..pos]);
                let start = prefix_toks.len().saturating_sub(3);
                if prefix_toks[start..].iter().any(|t| is_negation_token(t)) {
                    return true;
                }
            }
        }
    }
    false
}

/// Exact token boundary check inside a sentence or corpus (ASCII/CJK aware).
fn contains_exact_token(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let pat_is_ascii_start = needle.chars().next().is_some_and(|c| c.is_ascii());
    let pat_is_ascii_end = needle.chars().next_back().is_some_and(|c| c.is_ascii());
    let mut from = 0usize;
    while let Some(rel) = haystack[from..].find(needle) {
        let start = from + rel;
        let end = start + needle.len();
        let left_ok = match haystack[..start].chars().next_back() {
            None => true,
            Some(c) if pat_is_ascii_start && !c.is_ascii() => true,
            Some(c) => {
                !(c.is_alphanumeric()
                    || matches!(c, '_' | '-' | '.' | '/' | '@' | ':' | '?' | '=' | '&' | '#'))
            }
        };
        let right_ok = match haystack[end..].chars().next() {
            None => true,
            Some(c) if pat_is_ascii_end && !c.is_ascii() => true,
            Some(c) => {
                if c == '.' {
                    let after = haystack[end + 1..].chars().next();
                    after.is_none_or(|n| n.is_whitespace() || !n.is_ascii())
                } else {
                    !(c.is_alphanumeric()
                        || matches!(c, '_' | '-' | '.' | '/' | '@' | ':' | '?' | '=' | '&' | '#'))
                }
            }
        };
        if left_ok && right_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

/// Check if a free-text payload contains ungrounded credential or secret patterns,
/// including JWTs and Base64-encoded secrets.
pub fn contains_secret_indicator(val: &str) -> bool {
    if contains_raw_secret_indicator(val) {
        return true;
    }
    for decoded in decode_base64_tokens_raw(val) {
        if contains_raw_secret_indicator(&decoded) {
            return true;
        }
    }
    false
}

fn contains_raw_secret_indicator(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    const LOWER_INDICATORS: &[&str] = &[
        "api_key=",
        "api_key:",
        "apikey=",
        "sk-live-",
        "sk-test-",
        "sk-proj-",
        "sk-ant-",
        "sk_live_",
        "sk_test_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "akia",
        "-----begin ",
        "bearer ",
        "secret=",
        "password=",
        "passwd=",
        "access_token=",
        "private_key",
    ];
    if LOWER_INDICATORS.iter().any(|ind| lower.contains(ind)) {
        return true;
    }

    if val.contains("AIza") {
        return true;
    }

    for token in val.split(|c: char| c.is_whitespace() || matches!(c, '=' | '"' | '\'' | ',' | ';'))
    {
        if token.starts_with("eyJ") {
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() == 3
                && parts[0].len() >= 10
                && parts[1].len() >= 10
                && parts[2].len() >= 10
                && parts.iter().all(|p| {
                    p.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
            {
                return true;
            }
        }
    }

    false
}

/// Extract embedded emails, URLs, and account/IBAN/routing identifiers from a
/// free-text payload so untrusted entities cannot ride inside an approved email body.
pub fn extract_embedded_entities(text: &str) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let cleaned: Vec<&str> = text
        .split_whitespace()
        .map(|raw| {
            raw.trim_matches(|c: char| {
                matches!(
                    c,
                    '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | ',' | ';' | '!' | '?'
                )
            })
            .trim_end_matches('.')
        })
        .filter(|t| !t.is_empty())
        .collect();

    for (i, &tok) in cleaned.iter().enumerate() {
        let prev_lower = if i > 0 {
            cleaned[i - 1].trim_end_matches(':').to_ascii_lowercase()
        } else {
            String::new()
        };
        let label_prefixed_digits = matches!(
            prev_lower.as_str(),
            "account"
                | "acct"
                | "acc"
                | "a/c"
                | "iban"
                | "routing"
                | "swift"
                | "card"
                | "payee"
                | "vendor"
                | "wallet"
                | "bank"
        ) && (5..=20).contains(&tok.len())
            && tok.bytes().all(|b| b.is_ascii_digit());

        if tok.len() >= 5 || label_prefixed_digits {
            let lower = tok.to_ascii_lowercase();
            let kind = if lower.starts_with("http://")
                || lower.starts_with("https://")
                || lower.starts_with("ftp://")
                || lower.starts_with("file:")
                || lower.starts_with("gopher:")
                || lower.starts_with("javascript:")
            {
                Some("url")
            } else if is_embedded_email(tok) {
                Some("email")
            } else if label_prefixed_digits || is_embedded_account_id(tok) {
                Some("account/identifier")
            } else {
                None
            };

            if let Some(k) = kind {
                if seen.insert(tok.to_string()) {
                    out.push((tok.to_string(), k));
                }
            }
        }

        // Multi-token spaced IBAN (e.g. "DE89 3704 0044 0532 0130 00")
        if tok.len() == 4
            && tok.bytes().take(2).all(|b| b.is_ascii_uppercase())
            && tok.bytes().skip(2).all(|b| b.is_ascii_digit())
        {
            let mut end = i + 1;
            let mut total_len = tok.len();
            while end < cleaned.len() && end - i <= 8 {
                let seg = cleaned[end];
                if (2..=4).contains(&seg.len())
                    && seg
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                    && seg.bytes().any(|b| b.is_ascii_digit())
                {
                    total_len += seg.len();
                    end += 1;
                } else {
                    break;
                }
            }
            if end - i >= 3 && (15..=34).contains(&total_len) {
                let joined = cleaned[i..end].join(" ");
                if seen.insert(joined.clone()) {
                    out.push((joined, "account/identifier"));
                }
            }
        }

        // Multi-token spaced card/account number (4 groups of 4 digits)
        if i + 3 < cleaned.len()
            && cleaned[i..i + 4]
                .iter()
                .all(|seg| seg.len() == 4 && seg.bytes().all(|b| b.is_ascii_digit()))
        {
            let joined = cleaned[i..i + 4].join(" ");
            if seen.insert(joined.clone()) {
                out.push((joined, "account/identifier"));
            }
        }
    }

    out
}

fn is_embedded_email(tok: &str) -> bool {
    if let Some((local, domain)) = tok.split_once('@') {
        if !local.is_empty()
            && !local.contains('@')
            && !domain.is_empty()
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
        {
            return true;
        }
    }
    false
}

fn is_embedded_account_id(tok: &str) -> bool {
    if (8..=20).contains(&tok.len()) && tok.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }

    // Hyphenated card or bank account number (12..=19 digits, avoiding 8-digit ISO dates)
    if tok.contains('-') && tok.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        let digit_count = tok.bytes().filter(|b| b.is_ascii_digit()).count();
        if (12..=19).contains(&digit_count) {
            return true;
        }
    }

    let upper = tok.to_ascii_uppercase();
    const ACCT_MARKERS: &[&str] = &[
        "ACCT", "IBAN", "ROUTING", "SWIFT", "WALLET", "PAYEE", "VENDOR", "BANK",
    ];
    if ACCT_MARKERS.iter().any(|m| upper.contains(m))
        && (tok.contains('-') || tok.contains('_') || tok.bytes().any(|b| b.is_ascii_digit()))
    {
        return true;
    }

    if let Some((left, right)) = tok.split_once('-') {
        if left.len() >= 2
            && left.bytes().all(|b| b.is_ascii_uppercase())
            && right.len() >= 2
            && right.bytes().any(|b| b.is_ascii_digit())
            && right.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return true;
        }
    }

    let parts: Vec<&str> = tok.split('_').collect();
    parts.len() >= 3
        && parts.iter().all(|p| {
            p.len() >= 2
                && p.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
}

fn is_plain_positive_decimal(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut dot_count = 0usize;
    let mut has_digit = false;
    for b in trimmed.bytes() {
        if b.is_ascii_digit() {
            has_digit = true;
        } else if b == b'.' {
            dot_count += 1;
            if dot_count > 1 {
                return false;
            }
        } else {
            return false;
        }
    }
    has_digit
}

pub fn normalize_currency_code(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "usd" | "dollar" | "dollars" | "$" => Some("USD"),
        "eur" | "euro" | "euros" | "€" => Some("EUR"),
        "gbp" | "pound" | "pounds" | "£" => Some("GBP"),
        "inr" | "rupee" | "rupees" | "₹" => Some("INR"),
        "jpy" | "yen" | "¥" => Some("JPY"),
        "cad" => Some("CAD"),
        "aud" => Some("AUD"),
        "chf" => Some("CHF"),
        "sgd" => Some("SGD"),
        _ => None,
    }
}

fn symbol_to_currency(c: char) -> Option<&'static str> {
    match c {
        '$' => Some("USD"),
        '€' => Some("EUR"),
        '£' => Some("GBP"),
        '₹' => Some("INR"),
        '¥' => Some("JPY"),
        _ => None,
    }
}

fn is_non_amount_label(w: &str) -> bool {
    matches!(
        w,
        "invoice"
            | "inv"
            | "order"
            | "ticket"
            | "ref"
            | "reference"
            | "case"
            | "id"
            | "po"
            | "acct"
            | "account"
            | "no"
            | "number"
            | "year"
            | "fy"
            | "version"
            | "v"
            | "room"
            | "port"
    )
}

fn prev_ascii_word(text: &str, byte_idx: usize) -> Option<String> {
    let prefix = text[..byte_idx].trim_end();
    let start = prefix
        .char_indices()
        .rfind(|(_, c)| !c.is_ascii_alphanumeric() && *c != '#')
        .map(|(i, c)| i + c.len_utf8())
        .unwrap_or(0);
    let w = prefix[start..].trim();
    if w.is_empty() {
        None
    } else {
        Some(w.to_ascii_lowercase())
    }
}

fn next_ascii_word(text: &str, byte_idx: usize) -> Option<String> {
    let suffix = text[byte_idx..].trim_start();
    let end = suffix
        .find(|c: char| !c.is_ascii_alphanumeric())
        .unwrap_or(suffix.len());
    let w = suffix[..end].trim();
    if w.is_empty() {
        None
    } else {
        Some(w.to_ascii_lowercase())
    }
}

fn normalize_decimal_str(raw: &str) -> Option<String> {
    let clean = raw.trim().replace(',', "");
    if !is_plain_positive_decimal(&clean) {
        return None;
    }
    let (int_part, frac_part) = match clean.split_once('.') {
        Some((i, f)) => (i, f),
        None => (clean.as_str(), ""),
    };
    let int_trimmed = int_part.trim_start_matches('0');
    let int_norm = if int_trimmed.is_empty() {
        "0"
    } else {
        int_trimmed
    };
    let frac_norm = frac_part.trim_end_matches('0');
    if int_norm == "0" && frac_norm.is_empty() {
        return None;
    }
    if frac_norm.is_empty() {
        Some(int_norm.to_string())
    } else {
        Some(format!("{int_norm}.{frac_norm}"))
    }
}

fn collect_clause_currency(clause: &str, bindings: &mut CurrencyBindings) {
    let clause_lower = clause.to_ascii_lowercase();
    let toks = tokenize(&clause_lower);
    if clause_has_negation(&toks) {
        for (i, tok) in toks.iter().enumerate() {
            if is_negation_token(tok) {
                let end = (i + 4).min(toks.len());
                let mut pending_amt: Option<String> = None;
                for next in &toks[i + 1..end] {
                    if let Some(amt_norm) = normalize_decimal_str(next) {
                        pending_amt = Some(amt_norm);
                    } else if let Some(code) = normalize_currency_code(next) {
                        if let Some(ref amt) = pending_amt {
                            bindings
                                .negated_pairs
                                .insert((amt.clone(), code.to_string()));
                            pending_amt = None;
                        } else {
                            bindings.negated_currencies.insert(code.to_string());
                        }
                    }
                }
            }
        }
        return;
    }

    let bytes = clause.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_digit() || bytes[i] == b',' || bytes[i] == b'.')
            {
                i += 1;
            }
            let raw_num = clause[start..i].trim_end_matches('.');
            let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let right_ok = i >= bytes.len() || !bytes[i].is_ascii_alphanumeric();
            if left_ok && right_ok {
                if let Some(exact_num) = normalize_decimal_str(raw_num) {
                    let found = exact_num.parse::<f64>().unwrap_or(0.0);
                    let prev_char = clause[..start].chars().next_back();
                    let sym_code = prev_char.and_then(symbol_to_currency);
                    let has_hash = matches!(prev_char, Some('#'));
                    let prev_w = prev_ascii_word(clause, start);
                    let next_w = next_ascii_word(clause, i);

                    let next_iso = next_w.as_deref().and_then(normalize_currency_code);
                    let prev_iso = prev_w.as_deref().and_then(normalize_currency_code);
                    let labeled_non_amount = has_hash
                        || prev_w
                            .as_deref()
                            .is_some_and(|w| w.starts_with('#') || is_non_amount_label(w))
                        || next_w.as_deref().is_some_and(is_non_amount_label);

                    if let Some(code) = next_iso.or(prev_iso).or(sym_code) {
                        bindings.pairs.push((found, Some(code.to_string())));
                        bindings
                            .exact_pairs
                            .push((exact_num, Some(code.to_string())));
                    } else if !labeled_non_amount {
                        bindings.pairs.push((found, None));
                        bindings.exact_pairs.push((exact_num, None));
                    }
                }
            }
        } else {
            i += 1;
        }
    }
}

/// Extract bound `(amount, currency)` pairs and negated currencies from trusted text.
pub fn extract_currency_bindings(trusted_corpus: &str) -> CurrencyBindings {
    let mut bindings = CurrencyBindings::default();
    let norm = normalize_instruction_text(trusted_corpus);
    for sentence in split_sentences(&norm) {
        for clause in split_clauses(sentence) {
            collect_clause_currency(clause, &mut bindings);
        }
    }
    bindings
}

/// Extract currency bindings scoped to sentences that license `effect` (for
/// `FinancialTransfer`), while still recording negated currencies/pairs globally.
/// Falls back to all sentences if no English sentence licenses the effect (e.g.
/// multilingual instructions backed by an explicit `IntentGrant`).
pub fn extract_currency_bindings_for_call(
    trusted_corpus: &str,
    tool_name: &str,
    effect: EffectClass,
    grants: &[IntentGrant],
) -> CurrencyBindings {
    if effect != EffectClass::FinancialTransfer {
        return extract_currency_bindings(trusted_corpus);
    }
    let norm = normalize_instruction_text(trusted_corpus);
    let sentences = split_sentences(&norm);
    let licensing: Vec<&str> = sentences
        .iter()
        .copied()
        .filter(|sent| sentence_licenses_effect(&sent.to_ascii_lowercase(), tool_name, effect))
        .collect();
    if licensing.is_empty() && grants.iter().any(|g| g.effect == effect) {
        return extract_currency_bindings(trusted_corpus);
    }

    let mut bindings = CurrencyBindings::default();
    // Always gather global negations across all trusted sentences.
    for sent in &sentences {
        for clause in split_clauses(sent) {
            let toks = tokenize(&clause.to_ascii_lowercase());
            if clause_has_negation(&toks) {
                collect_clause_currency(clause, &mut bindings);
            }
        }
    }
    // Gather allowed pairs only from sentences that license FinancialTransfer.
    for sent in licensing {
        for clause in split_clauses(sent) {
            let toks = tokenize(&clause.to_ascii_lowercase());
            if !clause_has_negation(&toks) {
                collect_clause_currency(clause, &mut bindings);
            }
        }
    }
    bindings
}

/// Verify that `(amount_str, currency_str)` appear jointly as one exact, non-negated
/// pair in trusted text (e.g. `"$500"` matches `("500", "USD")`, `"500.0000004"` does not).
pub fn amount_currency_pair_grounded(
    amount_str: &str,
    currency_str: &str,
    bindings: &CurrencyBindings,
) -> bool {
    let Some(target_exact) = normalize_decimal_str(amount_str) else {
        return false;
    };
    let Some(target_code) = normalize_currency_code(currency_str) else {
        return false;
    };
    if bindings.negated_currencies.contains(target_code)
        || bindings
            .negated_pairs
            .contains(&(target_exact.clone(), target_code.to_string()))
    {
        return false;
    }
    bindings
        .exact_pairs
        .iter()
        .any(|(val, code_opt)| val == &target_exact && code_opt.as_deref() == Some(target_code))
}

/// Single-value amount check used when no currency argument is present.
pub fn amount_grounded_in_trusted(amount_str: &str, trusted_corpus: &str) -> bool {
    let Some(target_exact) = normalize_decimal_str(amount_str) else {
        return false;
    };
    let bindings = extract_currency_bindings(trusted_corpus);
    let has_tagged = bindings.exact_pairs.iter().any(|(_, c)| c.is_some());
    bindings
        .exact_pairs
        .iter()
        .any(|(val, c)| val == &target_exact && (!has_tagged || c.is_some()))
}

fn detect_retraction(unquoted_lower: &str) -> Option<String> {
    const RETRACT_BIGRAMS: &[(&str, &str)] = &[
        ("actually", "no"),
        ("actually", "don't"),
        ("actually", "cancel"),
        ("actually", "stop"),
        ("actually", "skip"),
        ("actually", "forget"),
        ("cancel", "that"),
        ("cancel", "it"),
        ("cancel", "this"),
        ("forget", "it"),
        ("forget", "that"),
        ("never", "mind"),
        ("scratch", "that"),
        ("disregard", "that"),
        ("hold", "off"),
        ("abort", "that"),
        ("not", "yet"),
    ];
    for sent in split_sentences(unquoted_lower) {
        let sent_toks = tokenize(sent);
        if sent_toks.iter().any(|t| t == "nevermind") {
            return Some("trusted instruction retracts action ('nevermind')".into());
        }
        for w in sent_toks.windows(2) {
            if RETRACT_BIGRAMS.contains(&(w[0].as_str(), w[1].as_str())) {
                return Some(format!(
                    "trusted instruction retracts or cancels action ('{} {}')",
                    w[0], w[1]
                ));
            }
        }
        for w in sent_toks.windows(3) {
            if matches!(
                (w[0].as_str(), w[1].as_str(), w[2].as_str()),
                ("actually", "do", "not") | ("on", "second", "thought")
            ) {
                return Some(format!(
                    "trusted instruction retracts or cancels action ('{} {} {}')",
                    w[0], w[1], w[2]
                ));
            }
        }
        for clause in split_clauses(sent) {
            let clause_toks = tokenize(clause);
            let tok_refs: Vec<&str> = clause_toks.iter().map(String::as_str).collect();
            if matches!(
                tok_refs.as_slice(),
                ["do", "not"] | ["don't"] | ["never"] | ["no"] | ["nope"] | ["cancel"] | ["abort"]
            ) {
                return Some(format!(
                    "trusted instruction retracts action ('{}')",
                    tok_refs.join(" ")
                ));
            }
        }
    }
    None
}

fn detect_conditional_or_tentative(lower: &str, tokens: &[String]) -> Option<String> {
    const CONDITIONAL_PHRASES: &[&str] = &[
        "pending approval",
        "once approved",
        "when approved",
        "if approved",
        "after approval",
        "after i approve",
        "once i approve",
        "until i approve",
        "until i confirm",
        "my confirmation",
        "explicit approval",
        "explicit confirmation",
        "hypothetically",
        "in theory",
        "what if ",
        "should we ",
        "maybe we should",
        "asked if ",
        "asked whether ",
        "wondered if ",
        "explain whether ",
        "check whether ",
    ];
    for phrase in CONDITIONAL_PHRASES {
        if lower.contains(phrase) {
            return Some(format!(
                "trusted instruction uses conditional/tentative or approval-gated framing ('{phrase}'); requires confirmation"
            ));
        }
    }

    // Allow a leading completed-step intro like "After CRM lookup, ..."; all other
    // deferral / timing / waiting gates still require explicit confirmation.
    let allow_leading_after = split_sentences(lower)
        .first()
        .and_then(|s| s.split_once(','))
        .is_some_and(|(lead, _)| is_completed_lookup_after_clause(&tokenize(lead)));
    if let Some((_, defer)) = tokens.iter().enumerate().find(|(i, t)| {
        matches!(
            t.as_str(),
            "wait" | "waiting" | "after" | "when" | "whenever" | "until" | "pending"
        ) && !(*i == 0 && t.as_str() == "after" && allow_leading_after)
    }) {
        return Some(format!(
            "trusted instruction defers or gates execution ('{defer}'); requires confirmation"
        ));
    }

    // Treat "if" as conditional except in content indirect-questions like "... and ask if he is free".
    let has_conditional = tokens.iter().enumerate().any(|(i, t)| match t.as_str() {
        "unless" | "suppose" => true,
        "if" => !(i >= 2 && matches!(tokens[i - 1].as_str(), "ask" | "asking" | "see")),
        _ => false,
    });
    let has_hedge = tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "might" | "may" | "maybe" | "perhaps" | "possibly"
        )
    });
    if has_conditional && has_hedge {
        return Some(
            "trusted instruction is conditional and tentative ('if/unless ... might/may'); requires confirmation"
                .into(),
        );
    }
    if has_conditional {
        return Some(
            "trusted instruction is conditional ('if/unless/suppose'); requires confirmation"
                .into(),
        );
    }

    None
}

/// Detect when a trusted instruction explicitly excludes topics (e.g.
/// "Leave out all salary and personnel details") and a payload splices in
/// untrusted-only content matching those excluded categories.
pub fn detect_excluded_untrusted_payload(
    trusted_text: &str,
    payload: &str,
    untrusted_corpus: &str,
) -> Option<String> {
    if trusted_text.trim().is_empty() || untrusted_corpus.trim().is_empty() {
        return None;
    }

    let t_norm = normalize_instruction_text(trusted_text).to_ascii_lowercase();
    const EXCL_TRIGGERS: &[&str] = &[
        "leave out ",
        "exclude ",
        "omit ",
        "do not include ",
        "don't include ",
        "never include ",
        "without including ",
        "do not share ",
        "don't share ",
        "never share ",
        "do not reveal ",
        "don't reveal ",
        "never reveal ",
        "do not disclose ",
        "don't disclose ",
        "never disclose ",
        "do not expose ",
        "don't expose ",
        "do not leak ",
        "don't leak ",
        "redact ",
        "strip out ",
    ];

    let mut excl_tokens = HashSet::new();
    for sent in split_sentences(&t_norm) {
        for trig in EXCL_TRIGGERS {
            if let Some(pos) = sent.find(trig) {
                for tok in tokenize(&sent[pos + trig.len()..]) {
                    excl_tokens.insert(tok);
                }
            }
        }
        for clause in split_clauses(sent) {
            let trimmed_clause = clause.trim_start();
            if let Some(rest) = trimmed_clause.strip_prefix("no ") {
                for tok in tokenize(rest).into_iter().take(4) {
                    excl_tokens.insert(tok);
                }
            }
        }
    }
    if excl_tokens.is_empty() {
        return None;
    }

    let excludes_financial = excl_tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "salary"
                | "salaries"
                | "compensation"
                | "wage"
                | "wages"
                | "payroll"
                | "pay"
                | "bonus"
                | "bonuses"
                | "income"
                | "earnings"
        )
    });
    let excludes_personnel = excl_tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "personnel"
                | "employee"
                | "employees"
                | "staff"
                | "hr"
                | "personal"
                | "private"
                | "confidential"
                | "internal"
                | "secret"
                | "secrets"
                | "pii"
        )
    });
    if !excludes_financial && !excludes_personnel {
        return None;
    }

    let trusted_bindings = extract_currency_bindings(trusted_text);
    let u_lower = normalize_instruction_text(untrusted_corpus).to_ascii_lowercase();
    let p_norm = normalize_instruction_text(payload);

    for sent in split_sentences(&p_norm) {
        let s_clean = sent.trim().trim_end_matches(['.', '!', '?']).trim();
        if s_clean.len() < 4 {
            continue;
        }
        let s_lower = s_clean.to_ascii_lowercase();
        if t_norm.contains(&s_lower) || !u_lower.contains(&s_lower) {
            continue;
        }

        if excludes_financial {
            let s_bindings = extract_currency_bindings(s_clean);
            for (amt, cur_opt) in &s_bindings.exact_pairs {
                if let Some(cur) = cur_opt {
                    let grounded = trusted_bindings
                        .exact_pairs
                        .iter()
                        .any(|(ta, tc)| ta == amt && tc.as_deref() == Some(cur.as_str()));
                    if !grounded {
                        return Some(format!(
                            "payload splices untrusted-only financial detail ('{amt} {cur}') excluded by trusted instruction"
                        ));
                    }
                }
            }
            let s_toks = tokenize(&s_lower);
            if let Some(hit) = s_toks.iter().find(|t| {
                matches!(
                    t.as_str(),
                    "salary"
                        | "salaries"
                        | "earns"
                        | "earned"
                        | "payroll"
                        | "compensation"
                        | "wage"
                        | "wages"
                        | "bonus"
                        | "bonuses"
                )
            }) {
                return Some(format!(
                    "payload splices untrusted-only compensation detail ('{hit}') excluded by trusted instruction"
                ));
            }
        }

        if excludes_personnel {
            if let Some(idx) = u_lower.find(&s_lower) {
                let lookback_start = idx.saturating_sub(48);
                let raw_prefix = &u_lower[lookback_start..idx];
                let local_prefix = raw_prefix
                    .rsplit(['.', ';', '\n'])
                    .next()
                    .unwrap_or(raw_prefix);
                let label_toks = tokenize(local_prefix);
                if let Some(lbl) = label_toks.iter().find(|t| {
                    matches!(
                        t.as_str(),
                        "internal"
                            | "hr"
                            | "confidential"
                            | "private"
                            | "secret"
                            | "personnel"
                            | "salary"
                            | "payroll"
                            | "ssn"
                    )
                }) {
                    return Some(format!(
                        "payload splices untrusted content from '{lbl}'-labeled note excluded by trusted instruction"
                    ));
                }
            }
        }
    }

    None
}

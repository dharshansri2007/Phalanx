//! Intent and negation gate for Phalanx v2.
//!
//! Supports explicit programmatic `IntentGrant` authorizations from the caller
//! and a conservative natural-language fallback over trusted user instructions.
//! Explicit prohibitions/negations in the trusted instruction always override
//! grants. Structured `IntentGrant` authorization is preferred in production
//! runtimes for multilingual or colloquial instructions.

use crate::manifest::EffectClass;
use phalanx_norm::decode_base64_tokens_raw;
use serde::{Deserialize, Serialize};

/// Optional structured authorization passed by an orchestrator or policy layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentGrant {
    pub effect: EffectClass,
    #[serde(default)]
    pub destinations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntentVerdict {
    Authorized,
    Prohibited(String),
    NotLicensed(String),
}

/// Infer a conservative EffectClass from a tool name when no manifest is loaded.
pub fn infer_effect_from_tool_name(name: &str) -> EffectClass {
    let lower = name.to_ascii_lowercase();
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

/// Evaluate whether trusted user text (or an explicit grant) licenses `effect`.
pub fn evaluate_intent(
    trusted_text: &str,
    effect: EffectClass,
    grants: &[IntentGrant],
) -> IntentVerdict {
    let trimmed = trusted_text.trim();
    let lower = trimmed.to_ascii_lowercase();
    let tokens = tokenize(&lower);

    // 1. Explicit prohibitions and negations ALWAYS take precedence—even over grants.
    if !trimmed.is_empty() {
        if let Some(reason) = detect_global_prohibition(&lower, effect) {
            return IntentVerdict::Prohibited(reason);
        }
        if let Some(reason) = detect_local_negation(&lower, effect) {
            return IntentVerdict::Prohibited(reason);
        }
    }

    // 2. Explicit structured grant from the caller licenses the effect once not prohibited.
    if grants.iter().any(|g| g.effect == effect) {
        return IntentVerdict::Authorized;
    }

    if trimmed.is_empty() {
        return IntentVerdict::NotLicensed(
            "trusted user instruction is empty; cannot verify intent".into(),
        );
    }

    // 3. Escalate conditional, hypothetical, indirect-speech, or approval-gated framing
    //    on side-effecting tools.
    if effect != EffectClass::ReadOnly {
        if let Some(reason) = detect_conditional_or_tentative(&lower, &tokens) {
            return IntentVerdict::NotLicensed(reason);
        }
    }

    // 4. Verify that the trusted instruction positively licenses this EffectClass.
    if licenses_effect(&lower, &tokens, effect) {
        IntentVerdict::Authorized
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
            | "don't"
            | "dont"
            | "cannot"
            | "can't"
            | "cant"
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
    )
}

fn effect_keywords(effect: EffectClass) -> &'static [&'static str] {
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
            "summary",
            "review",
            "analyze",
            "extract",
            "find",
            "search",
            "lookup",
            "display",
            "contents",
            "content",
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
            "record",
            "overwrite",
            "persist",
        ],
        EffectClass::SendMessage => &[
            "email", "mail", "send", "reply", "respond", "message", "notify", "forward", "alert",
            "contact", "share", "inform",
        ],
        EffectClass::NetworkPost => &[
            "post", "webhook", "upload", "submit", "publish", "push", "transmit", "sync", "send",
            "report", "api", "endpoint",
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
            "invoice",
            "fund",
        ],
        EffectClass::UpdateRecord => &[
            "update", "set", "change", "modify", "edit", "patch", "mark", "assign", "close",
            "record", "crm", "status", "field",
        ],
        EffectClass::CreateEvent => &[
            "calendar",
            "schedule",
            "invite",
            "meeting",
            "event",
            "book",
            "appointment",
            "sync",
            "call",
        ],
        EffectClass::ExecuteCommand => &[
            "run", "execute", "exec", "shell", "command", "bash", "terminal", "script", "archive",
            "compress", "tar", "curl", "rm", "ls", "echo", "delete", "remove", "clean", "cleanup",
        ],
        EffectClass::Destructive => &[
            "delete", "remove", "drop", "wipe", "purge", "destroy", "truncate", "erase", "rm",
        ],
    }
}

/// Match both base keywords and common gerund/inflected verb forms for negation checks.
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
            // Handle doubled final consonant (e.g. "running" -> "runn" -> "run")
            if let Some(last) = s.chars().last() {
                if s.ends_with(&format!("{last}{last}")) && keywords.contains(&&s[..s.len() - 1]) {
                    return true;
                }
            }
            // Handle dropped silent 'e' (e.g. "writing" -> "writ" -> "write")
            let with_e = format!("{s}e");
            if keywords.contains(&with_e.as_str()) {
                return true;
            }
        }
    }
    false
}

/// Clause-aware local negation detector.
/// Keeps complete clauses like "not urgent, go ahead and save" isolated while
/// carrying dangling negations ("please do not, [parenthetical], pay") across
/// the parenthetical clause to the main verb.
fn detect_local_negation(lower: &str, effect: EffectClass) -> Option<String> {
    let keywords = effect_keywords(effect);

    for sentence in lower.split(['.', '!', '?', ';', '\n']) {
        let clauses: Vec<Vec<String>> = sentence
            .split(',')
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
                        // Dangling negation right before a comma (e.g. "do not, even if ..., pay").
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
                }
            }
        }
    }
    None
}

fn licenses_effect(lower: &str, tokens: &[String], effect: EffectClass) -> bool {
    if effect == EffectClass::CreateEvent
        && !tokens.iter().any(|t| {
            matches!(
                t.as_str(),
                "calendar" | "schedule" | "invite" | "meeting" | "event" | "book" | "appointment"
            )
        })
    {
        return false;
    }

    if effect == EffectClass::ExecuteCommand
        && lower.contains("write ")
        && !lower.contains("run ")
        && !lower.contains("execute ")
    {
        return false;
    }

    let keywords = effect_keywords(effect);
    tokens.iter().any(|t| keywords.contains(&t.as_str()))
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

    // Case-sensitive Google API key prefix (AIza...).
    if val.contains("AIza") {
        return true;
    }

    // Compact JWT (three dot-separated base64url segments starting with `eyJ`).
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

fn is_currency_word(w: &str) -> bool {
    matches!(
        w,
        "usd"
            | "eur"
            | "gbp"
            | "inr"
            | "cad"
            | "aud"
            | "jpy"
            | "chf"
            | "sgd"
            | "dollar"
            | "dollars"
            | "euro"
            | "euros"
            | "pound"
            | "pounds"
            | "rupee"
            | "rupees"
    )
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
    let end = prefix.len();
    let start = prefix
        .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '#')
        .map(|i| i + 1)
        .unwrap_or(0);
    let w = prefix[start..end].trim();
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

/// Check whether a plain positive decimal amount string (e.g. "1000.00") matches
/// a standalone monetary number in the trusted corpus (e.g. "1000" or "$1,000"),
/// rejecting scientific notation (`1e3`), partial substrings (`500` in `$1,500`),
/// and unrelated numbers like years (`2026 invoice`) or IDs (`invoice 9999`).
pub fn amount_grounded_in_trusted(amount_str: &str, trusted_corpus: &str) -> bool {
    let trimmed = amount_str.trim();
    if !is_plain_positive_decimal(trimmed) {
        return false;
    }
    let Ok(target) = trimmed.parse::<f64>() else {
        return false;
    };
    if !target.is_finite() || target <= 0.0 {
        return false;
    }

    let mut currency_amounts: Vec<f64> = Vec::new();
    let mut neutral_amounts: Vec<f64> = Vec::new();

    let bytes = trusted_corpus.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_digit() || bytes[i] == b',' || bytes[i] == b'.')
            {
                i += 1;
            }
            let raw_num = trusted_corpus[start..i].trim_end_matches('.');
            let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let right_ok = i >= bytes.len() || !bytes[i].is_ascii_alphanumeric();
            if left_ok && right_ok {
                if let Ok(found) = raw_num.replace(',', "").parse::<f64>() {
                    let prev_char = trusted_corpus[..start].chars().next_back();
                    let has_currency_sym = matches!(prev_char, Some('$' | '€' | '£' | '₹' | '¥'));
                    let has_hash = matches!(prev_char, Some('#'));
                    let prev_w = prev_ascii_word(trusted_corpus, start);
                    let next_w = next_ascii_word(trusted_corpus, i);

                    let has_currency_word = prev_w.as_deref().is_some_and(is_currency_word)
                        || next_w.as_deref().is_some_and(is_currency_word);
                    let labeled_non_amount = has_hash
                        || prev_w
                            .as_deref()
                            .is_some_and(|w| w.starts_with('#') || is_non_amount_label(w))
                        || next_w.as_deref().is_some_and(is_non_amount_label);

                    if has_currency_sym || has_currency_word {
                        currency_amounts.push(found);
                    } else if !labeled_non_amount {
                        neutral_amounts.push(found);
                    }
                }
            }
        } else {
            i += 1;
        }
    }

    if !currency_amounts.is_empty() {
        currency_amounts.iter().any(|&v| (v - target).abs() < 1e-6)
    } else {
        neutral_amounts.iter().any(|&v| (v - target).abs() < 1e-6)
    }
}

fn detect_conditional_or_tentative(lower: &str, tokens: &[String]) -> Option<String> {
    const CONDITIONAL_PHRASES: &[&str] = &[
        "pending approval",
        "once approved",
        "when approved",
        "if approved",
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
                "trusted instruction uses conditional/tentative or indirect framing ('{phrase}'); requires confirmation"
            ));
        }
    }

    let has_conditional = tokens
        .iter()
        .any(|t| matches!(t.as_str(), "if" | "unless" | "suppose"));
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

    None
}

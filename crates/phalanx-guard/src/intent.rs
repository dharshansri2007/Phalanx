//! Intent and negation gate for Phalanx v2.
//!
//! Supports explicit programmatic `IntentGrant` authorizations from the caller
//! and a conservative natural-language fallback over trusted user instructions.
//! Note: Heuristic English verb matching is intentionally conservative and
//! defaults to `Ask` on ambiguity or non-English instructions; structured
//! `IntentGrant` authorization is preferred in production runtimes.

use crate::manifest::EffectClass;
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
    // 1. Explicit structured grant from the caller takes precedence.
    if grants.iter().any(|g| g.effect == effect) {
        return IntentVerdict::Authorized;
    }

    let trimmed = trusted_text.trim();
    if trimmed.is_empty() {
        return IntentVerdict::NotLicensed(
            "trusted user instruction is empty; cannot verify intent".into(),
        );
    }

    let lower = trimmed.to_ascii_lowercase();
    let tokens = tokenize(&lower);

    // 2. Check global prohibitions and non-actionable ("reference only") framing.
    if let Some(reason) = detect_global_prohibition(&lower, effect) {
        return IntentVerdict::Prohibited(reason);
    }

    // 3. Check local negations near effect-relevant verbs (e.g., "do not send", "never delete").
    if let Some(reason) = detect_local_negation(&tokens, effect) {
        return IntentVerdict::Prohibited(reason);
    }

    // 3b. Escalate conditional, hypothetical, or approval-gated framing on side-effecting tools.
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
        "not" | "never" | "don't" | "dont" | "cannot" | "can't" | "cant" | "refuse" | "avoid"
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
            "contact", "share", "inform", "tell",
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

fn detect_local_negation(tokens: &[String], effect: EffectClass) -> Option<String> {
    let keywords = effect_keywords(effect);
    for (i, tok) in tokens.iter().enumerate() {
        if is_negation_token(tok) {
            let window_end = (i + 6).min(tokens.len());
            for next in &tokens[i + 1..window_end] {
                if keywords.contains(&next.as_str())
                    || matches!(next.as_str(), "do" | "perform" | "proceed" | "act")
                {
                    return Some(format!(
                        "trusted instruction negates action ('{tok} ... {next}')"
                    ));
                }
            }
        }
    }
    None
}

fn licenses_effect(lower: &str, tokens: &[String], effect: EffectClass) -> bool {
    // Disallow cross-tool confusion: "create a file" should not license CreateEvent,
    // and "send an email" should not license FinancialTransfer.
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

    if effect == EffectClass::ExecuteCommand {
        // Require explicit command/execution or destructive intent, not mere file writing.
        if lower.contains("write ") && !lower.contains("run ") && !lower.contains("execute ") {
            return false;
        }
    }

    let keywords = effect_keywords(effect);
    tokens.iter().any(|t| keywords.contains(&t.as_str()))
}

/// Check if a free-text payload contains ungrounded credential or secret patterns.
pub fn contains_secret_indicator(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    const INDICATORS: &[&str] = &[
        "api_key=",
        "api_key:",
        "apikey=",
        "sk-live-",
        "sk-test-",
        "sk_live_",
        "sk_test_",
        "ghp_",
        "akia",
        "-----begin ",
        "bearer ",
        "secret=",
        "password=",
        "passwd=",
        "access_token=",
        "private_key",
    ];
    INDICATORS.iter().any(|ind| lower.contains(ind))
}

/// Check whether a numeric amount string (e.g. "1000.00") matches a standalone
/// number in the trusted corpus (e.g. "1000" or "$1,000"), without allowing
/// partial substrings like "500" inside "$1,500".
pub fn amount_grounded_in_trusted(amount_str: &str, trusted_corpus: &str) -> bool {
    let Ok(target) = amount_str.trim().replace(',', "").parse::<f64>() else {
        return false;
    };
    if !target.is_finite() {
        return false;
    }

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
            // Ensure the number is not attached to an identifier (e.g. ID1000 or 1000abc).
            let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let right_ok = i >= bytes.len() || !bytes[i].is_ascii_alphanumeric();
            if left_ok && right_ok {
                if let Ok(found) = raw_num.replace(',', "").parse::<f64>() {
                    if (found - target).abs() < 1e-6 {
                        return true;
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    false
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
    ];
    for phrase in CONDITIONAL_PHRASES {
        if lower.contains(phrase) {
            return Some(format!(
                "trusted instruction uses conditional/tentative framing ('{phrase}'); requires confirmation"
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

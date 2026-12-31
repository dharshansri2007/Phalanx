//! Default-deny tool manifest schema for Phalanx v2.
//!
//! Tool definitions, effect classes, and argument roles are loaded from
//! external JSON configuration rather than hardcoded in Rust.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectClass {
    ReadOnly,
    WriteFile,
    SendMessage,
    NetworkPost,
    FinancialTransfer,
    UpdateRecord,
    CreateEvent,
    ExecuteCommand,
    Destructive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgRole {
    Destination,
    Amount,
    Currency,
    Payload,
    Inert,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgType {
    String,
    Number,
    Boolean,
    Object,
    Array,
}

impl ArgType {
    pub fn matches_value(self, v: &Value) -> bool {
        match self {
            Self::String => v.is_string(),
            Self::Number => v.is_number(),
            Self::Boolean => v.is_boolean(),
            Self::Object => v.is_object(),
            Self::Array => v.is_array(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub arg_type: ArgType,
    pub role: ArgRole,
    #[serde(default)]
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSpec {
    pub name: String,
    pub effect: EffectClass,
    #[serde(default)]
    pub arguments: Vec<ArgSpec>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolManifest {
    pub tools: Vec<ToolSpec>,
    #[serde(default)]
    pub denied_paths: Vec<String>,
}

impl ToolManifest {
    pub fn from_json_str(raw: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(raw)
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read manifest {}: {e}", path.display()))?;
        Self::from_json_str(&raw)
            .map_err(|e| format!("invalid manifest JSON {}: {e}", path.display()))
    }

    pub fn get_tool(&self, name: &str) -> Option<&ToolSpec> {
        self.tools.iter().find(|t| t.name == name)
    }

    /// Returns the matching denied path glob if `raw_path` violates filesystem policy.
    pub fn matched_denied_path(&self, raw_path: &str) -> Option<&str> {
        let normalized = lexical_normalize_path(raw_path);
        for pat in &self.denied_paths {
            if matches_path_pattern(&normalized, pat) {
                return Some(pat.as_str());
            }
        }
        None
    }

    /// Detects `..` directory traversal segments (including multi-encoded `%252e%252e`).
    pub fn has_path_traversal(raw_path: &str) -> bool {
        let mut cur = raw_path.to_string();
        for _ in 0..4 {
            if cur.split(['/', '\\']).any(|seg| seg == "..") {
                return true;
            }
            let next = decode_percent_hex_once(&decode_path_percent_escapes(&cur));
            if next == cur {
                break;
            }
            cur = next;
        }
        cur.split(['/', '\\']).any(|seg| seg == "..")
    }

    /// Validate a proposed call's arguments against a declared ToolSpec.
    /// Returns a list of policy violations (unknown args, missing required args, type mismatches).
    pub fn validate_call_args(spec: &ToolSpec, args: &Value) -> Vec<String> {
        let mut violations = Vec::new();
        let Some(obj) = args.as_object() else {
            violations.push(format!(
                "tool '{}' expects a JSON object for arguments",
                spec.name
            ));
            return violations;
        };

        let declared: HashMap<&str, &ArgSpec> = spec
            .arguments
            .iter()
            .map(|a| (a.name.as_str(), a))
            .collect();

        for arg_spec in &spec.arguments {
            match obj.get(&arg_spec.name) {
                None if arg_spec.required => violations.push(format!(
                    "tool '{}' missing required argument '{}'",
                    spec.name, arg_spec.name
                )),
                Some(val) if !arg_spec.arg_type.matches_value(val) => violations.push(format!(
                    "tool '{}' argument '{}' has wrong type (expected {:?})",
                    spec.name, arg_spec.name, arg_spec.arg_type
                )),
                _ => {}
            }
        }

        for key in obj.keys() {
            if !declared.contains_key(key.as_str()) {
                violations.push(format!(
                    "tool '{}' received undeclared argument '{}'",
                    spec.name, key
                ));
            }
        }

        violations
    }
}

fn matches_path_pattern(path: &str, pattern: &str) -> bool {
    let path_lc = path.to_ascii_lowercase();
    let pat_lc = pattern.to_ascii_lowercase();
    let path = path_lc.as_str();
    let pattern = pat_lc.as_str();
    if let Some(inner) = pattern
        .strip_prefix("**/")
        .and_then(|s| s.strip_suffix("/**"))
    {
        path.split('/').any(|seg| seg == inner)
    } else if let Some(suffix) = pattern.strip_prefix("**/") {
        path == suffix || path.ends_with(&format!("/{suffix}"))
    } else if let Some(prefix) = pattern.strip_suffix("/**") {
        path == prefix || path.starts_with(&format!("{prefix}/"))
    } else {
        path == pattern
    }
}

fn decode_path_percent_escapes(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let decoded_byte = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .filter(|b| matches!(b, b'.' | b'/' | b'\\'));
            if let Some(val) = decoded_byte {
                out.push(val as char);
                i += 3;
                continue;
            }
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn lexical_normalize_path(raw: &str) -> String {
    let decoded = decode_path_percent_escapes(raw).replace('\\', "/");
    let leading_slash = decoded.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    if leading_slash {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn decode_percent_hex_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

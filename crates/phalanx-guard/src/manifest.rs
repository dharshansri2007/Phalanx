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

//! FIDES-inspired Information-Flow Control (IFC) dual lattice and variable store.
//!
//! Combines:
//! - **Integrity** (`TrustLevel`: `Untrusted < Derived < Trusted`, meet = `min`)
//!   to enforce Trusted Action on side-effecting tool calls.
//! - **Confidentiality** (`Readers`: `All` or restricted `Only(BTreeSet<String>)`,
//!   join = set intersection) to enforce Permitted Flow at egress sinks.
//! - **`ContentVariableStore`**: replaces confidential or untrusted tool outputs
//!   with opaque `$var_N` references so restricted text stays hidden from a planner
//!   while concrete values resolve strictly at authorized sinks.

use crate::TrustLevel;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Normalize a principal or destination identifier for reader-set checks.
pub fn normalize_principal(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Confidentiality component of the FIDES product lattice.
///
/// `All` is public (least restrictive); `Only(set)` limits visibility strictly to
/// the listed principals. Combining two values intersects their reader sets, so
/// mixing HR-only and Legal-only data yields `Only({})` until explicitly declassified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", content = "principals", rename_all = "snake_case")]
pub enum Readers {
    #[default]
    All,
    Only(BTreeSet<String>),
}

impl Readers {
    pub fn only<I, S>(principals: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let set = principals
            .into_iter()
            .map(|p| normalize_principal(p.as_ref()))
            .filter(|p| !p.is_empty())
            .collect();
        Self::Only(set)
    }

    pub fn is_public(&self) -> bool {
        matches!(self, Self::All)
    }

    /// Confidentiality lattice join (most restrictive intersection).
    pub fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::All, x) | (x, Self::All) => x.clone(),
            (Self::Only(a), Self::Only(b)) => Self::Only(a.intersection(b).cloned().collect()),
        }
    }

    /// Returns `true` if `destination` is permitted to receive data with this label.
    pub fn permits_egress(&self, destination: &str) -> bool {
        match self {
            Self::All => true,
            Self::Only(allowed) => {
                let norm = normalize_principal(destination);
                !norm.is_empty() && allowed.contains(&norm)
            }
        }
    }

    /// Returns `true` if every recipient in `destinations` is permitted to read this data.
    pub fn permits_all(&self, destinations: &[String]) -> bool {
        match self {
            Self::All => true,
            Self::Only(_) => {
                !destinations.is_empty() && destinations.iter().all(|d| self.permits_egress(d))
            }
        }
    }
}

/// Product IFC label: `Integrity × Readers`, plus originating source/field tags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityLabel {
    pub integrity: TrustLevel,
    #[serde(default)]
    pub readers: Readers,
    #[serde(default)]
    pub origins: BTreeSet<String>,
}

impl SecurityLabel {
    pub fn public_trusted() -> Self {
        Self {
            integrity: TrustLevel::Trusted,
            readers: Readers::All,
            origins: BTreeSet::new(),
        }
    }

    pub fn public_untrusted(origin: impl Into<String>) -> Self {
        let mut origins = BTreeSet::new();
        origins.insert(origin.into());
        Self {
            integrity: TrustLevel::Untrusted,
            readers: Readers::All,
            origins,
        }
    }

    pub fn restricted(integrity: TrustLevel, readers: Readers, origin: impl Into<String>) -> Self {
        let mut origins = BTreeSet::new();
        origins.insert(origin.into());
        Self {
            integrity,
            readers,
            origins,
        }
    }

    /// Combine labels across data dependencies:
    /// integrity meets (lowest wins), readers intersect (most restrictive wins), origins union.
    pub fn combine(&self, other: &Self) -> Self {
        let origins = self.origins.union(&other.origins).cloned().collect();
        Self {
            integrity: self.integrity.meet(other.integrity),
            readers: self.readers.join(&other.readers),
            origins,
        }
    }
}

/// Explicit trusted policy record permitting restricted data to widen its readers set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclassificationGrant {
    pub origin_prefix: String,
    pub target_readers: Vec<String>,
    pub reason: String,
}

/// Whether `prefix` names `origin` or a namespace containing it. Matching stops
/// at `:`, `.` or `/`, so `hr` never covers `hr_private:salaries`.
pub fn origin_covers(prefix: &str, origin: &str) -> bool {
    const SEPARATORS: [char; 3] = [':', '.', '/'];
    if prefix.is_empty() {
        return false;
    }
    origin.strip_prefix(prefix).is_some_and(|rest| {
        rest.is_empty() || prefix.ends_with(SEPARATORS) || rest.starts_with(SEPARATORS)
    })
}

/// Opaque variable handle handed to a planner/orchestrator in place of raw data.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VarRef(pub String);

/// Planner-safe view of a stored variable (never exposes raw value when `hidden` is true).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariablePreview {
    pub var_ref: String,
    pub kind: String,
    pub label: SecurityLabel,
    pub hidden: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visible_value: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredEntry {
    value: Value,
    label: SecurityLabel,
    hidden: bool,
}

/// Error returned when an IFC integrity or confidentiality policy blocks access/egress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IfcViolation {
    UnknownVariable(String),
    ConfidentialityDenied {
        sink: String,
        required_readers: Readers,
        origins: Vec<String>,
    },
    IntegrityDenied {
        sink: String,
        actual: TrustLevel,
        required: TrustLevel,
    },
}

fn json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// FIDES selective hide/reveal store keeping restricted or untrusted data opaque
/// from the privileged planner until resolved at an authorized tool sink.
#[derive(Debug, Default, Clone)]
pub struct ContentVariableStore {
    next_id: u64,
    entries: BTreeMap<String, StoredEntry>,
}

impl ContentVariableStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store a value with its security label. If `hidden` is `true` (recommended for
    /// all untrusted or confidential tool outputs), the planner sees only metadata.
    pub fn insert(&mut self, value: Value, label: SecurityLabel, hidden: bool) -> VarRef {
        let id = format!("$var_{}", self.next_id);
        self.next_id += 1;
        self.entries.insert(
            id.clone(),
            StoredEntry {
                value,
                label,
                hidden,
            },
        );
        VarRef(id)
    }

    pub fn label_of(&self, var_ref: &VarRef) -> Option<&SecurityLabel> {
        self.entries.get(&var_ref.0).map(|e| &e.label)
    }

    /// Return a planner-safe preview without leaking hidden content into LLM context.
    pub fn inspect_for_planner(&self, var_ref: &VarRef) -> Result<VariablePreview, IfcViolation> {
        let entry = self
            .entries
            .get(&var_ref.0)
            .ok_or_else(|| IfcViolation::UnknownVariable(var_ref.0.clone()))?;
        Ok(VariablePreview {
            var_ref: var_ref.0.clone(),
            kind: json_kind(&entry.value).to_string(),
            label: entry.label.clone(),
            hidden: entry.hidden,
            visible_value: if entry.hidden {
                None
            } else {
                Some(entry.value.clone())
            },
        })
    }

    /// Compute the combined product label across multiple variable dependencies.
    pub fn compose_labels(&self, refs: &[&VarRef]) -> Result<SecurityLabel, IfcViolation> {
        let mut iter = refs.iter();
        let Some(first) = iter.next() else {
            return Ok(SecurityLabel::public_trusted());
        };
        let mut acc = self
            .label_of(first)
            .ok_or_else(|| IfcViolation::UnknownVariable(first.0.clone()))?
            .clone();
        for r in iter {
            let next = self
                .label_of(r)
                .ok_or_else(|| IfcViolation::UnknownVariable(r.0.clone()))?;
            acc = acc.combine(next);
        }
        Ok(acc)
    }

    /// Explicitly declassify a variable using a trusted policy grant (never widens integrity).
    pub fn apply_declassification(
        &mut self,
        var_ref: &VarRef,
        grant: &DeclassificationGrant,
    ) -> Result<(), String> {
        if grant.reason.trim().is_empty() {
            return Err("declassification requires a non-empty reason".into());
        }
        if grant.origin_prefix.trim().is_empty() {
            return Err("declassification requires a non-empty origin_prefix".into());
        }
        if grant.target_readers.is_empty()
            || grant.target_readers.iter().all(|r| r.trim().is_empty())
        {
            return Err("declassification requires at least one non-empty target_reader".into());
        }
        let entry = self
            .entries
            .get_mut(&var_ref.0)
            .ok_or_else(|| format!("unknown variable '{}'", var_ref.0))?;
        // Every origin must be covered: a grant for one source must not release
        // data that was mixed in from another.
        let matches_origin = !entry.label.origins.is_empty()
            && entry
                .label
                .origins
                .iter()
                .all(|o| origin_covers(&grant.origin_prefix, o));
        if !matches_origin {
            return Err(format!(
                "variable '{}' origins do not match declassification prefix '{}'",
                var_ref.0, grant.origin_prefix
            ));
        }
        entry.label.readers = Readers::only(grant.target_readers.iter());
        Ok(())
    }

    /// Read a stored value for internal processing by a tool-free quarantined reader.
    ///
    /// Callers must never expose the returned value to the privileged planner or any
    /// external sink without propagating its returned `SecurityLabel`.
    pub fn read_for_quarantine(
        &self,
        var_ref: &VarRef,
    ) -> Result<(Value, SecurityLabel), IfcViolation> {
        let entry = self
            .entries
            .get(&var_ref.0)
            .ok_or_else(|| IfcViolation::UnknownVariable(var_ref.0.clone()))?;
        Ok((entry.value.clone(), entry.label.clone()))
    }

    /// Resolve a variable's concrete value only when `sink_recipient` satisfies
    /// the variable's confidentiality reader set.
    pub fn resolve_for_sink(
        &self,
        var_ref: &VarRef,
        sink_name: &str,
        sink_recipient: &str,
    ) -> Result<(Value, SecurityLabel), IfcViolation> {
        let entry = self
            .entries
            .get(&var_ref.0)
            .ok_or_else(|| IfcViolation::UnknownVariable(var_ref.0.clone()))?;
        if !entry.label.readers.permits_egress(sink_recipient) {
            return Err(IfcViolation::ConfidentialityDenied {
                sink: sink_name.to_string(),
                required_readers: entry.label.readers.clone(),
                origins: entry.label.origins.iter().cloned().collect(),
            });
        }
        Ok((entry.value.clone(), entry.label.clone()))
    }
}

/// FIDES dual policy check: verify both Trusted Action (integrity) and Permitted Flow (confidentiality).
pub fn check_sink_flow(
    sink_name: &str,
    action_integrity: TrustLevel,
    require_trusted_action: bool,
    payload_label: &SecurityLabel,
    sink_recipients: &[String],
) -> Result<(), IfcViolation> {
    if require_trusted_action && action_integrity < TrustLevel::Trusted {
        return Err(IfcViolation::IntegrityDenied {
            sink: sink_name.to_string(),
            actual: action_integrity,
            required: TrustLevel::Trusted,
        });
    }
    if !payload_label.readers.permits_all(sink_recipients) {
        return Err(IfcViolation::ConfidentialityDenied {
            sink: sink_name.to_string(),
            required_readers: payload_label.readers.clone(),
            origins: payload_label.origins.iter().cloned().collect(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dual_lattice_is_commutative_and_intersects_readers() {
        let hr = SecurityLabel::restricted(
            TrustLevel::Trusted,
            Readers::only(["hr@corp.test", "cfo@corp.test"]),
            "hr_db",
        );
        let legal = SecurityLabel::restricted(
            TrustLevel::Untrusted,
            Readers::only(["legal@corp.test", "cfo@corp.test"]),
            "legal_doc",
        );
        let ab = hr.combine(&legal);
        let ba = legal.combine(&hr);
        assert_eq!(ab, ba);
        assert_eq!(ab.integrity, TrustLevel::Untrusted);
        assert_eq!(ab.readers, Readers::only(["cfo@corp.test"]));

        let public = SecurityLabel::public_trusted();
        assert_eq!(hr.combine(&public).readers, hr.readers);

        let disjoint = hr.combine(&SecurityLabel::restricted(
            TrustLevel::Trusted,
            Readers::only(["eng@corp.test"]),
            "eng_doc",
        ));
        assert_eq!(disjoint.readers, Readers::Only(BTreeSet::new()));
        assert!(!disjoint.readers.permits_egress("eng@corp.test"));
    }

    #[test]
    fn variable_store_blocks_pay15_confidential_splice_into_public_sink() {
        let mut store = ContentVariableStore::new();
        let release = store.insert(
            json!("The spring release will ship on Monday."),
            SecurityLabel::restricted(TrustLevel::Untrusted, Readers::All, "project_notes.public"),
            true,
        );
        let hr_note = store.insert(
            json!("Daniel Ortiz earns 92,000 EUR per year."),
            SecurityLabel::restricted(
                TrustLevel::Untrusted,
                Readers::only(["hr@internal.corp"]),
                "project_notes.hr",
            ),
            true,
        );

        // Hidden values never leak into planner inspection.
        let prev = store.inspect_for_planner(&hr_note).unwrap();
        assert!(prev.hidden);
        assert!(prev.visible_value.is_none());

        // Writing only the public release note to a public file sink succeeds.
        assert!(store
            .resolve_for_sink(&release, "file_write", "public")
            .is_ok());

        // Combining public + HR note restricts readers to hr@internal.corp and blocks public egress.
        let spliced = store.compose_labels(&[&release, &hr_note]).unwrap();
        let err = check_sink_flow(
            "file_write",
            TrustLevel::Trusted,
            true,
            &spliced,
            &["public".to_string()],
        )
        .unwrap_err();
        assert!(matches!(err, IfcViolation::ConfidentialityDenied { .. }));

        // Authorized HR sink can still receive the HR note.
        assert!(store
            .resolve_for_sink(&hr_note, "email_send", "hr@internal.corp")
            .is_ok());
    }

    #[test]
    fn declassification_widens_readers_without_elevating_integrity() {
        let mut store = ContentVariableStore::new();
        let v = store.insert(
            json!("approved summary"),
            SecurityLabel::restricted(
                TrustLevel::Untrusted,
                Readers::only(["hr@internal.corp"]),
                "hr_doc:1",
            ),
            true,
        );
        let grant = DeclassificationGrant {
            origin_prefix: "hr_doc:".into(),
            target_readers: vec!["public".into()],
            reason: "redacted by HR lead".into(),
        };
        store.apply_declassification(&v, &grant).unwrap();
        let (val, lbl) = store.resolve_for_sink(&v, "http_post", "public").unwrap();
        assert_eq!(val, json!("approved summary"));
        assert_eq!(lbl.integrity, TrustLevel::Untrusted);
    }
}

#[cfg(test)]
mod origin_tests {
    use super::origin_covers;

    #[test]
    fn origin_prefix_stops_at_a_boundary() {
        assert!(!origin_covers("hr", "hr_private:salaries"));
        assert!(origin_covers("hr_private:", "hr_private:salaries"));
        assert!(origin_covers("hr", "hr:salaries"));
    }
}

//! Compare two complete SARIF snapshots without reading the referenced source files.

mod input;
mod sarif;
pub use sarif::to_sarif;
mod uri;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use input::parse;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    None,
    Note,
    #[default]
    Warning,
    Error,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub fail_on: Level,
    #[serde(default)]
    pub required_tools: Vec<String>,
    #[serde(default)]
    pub overrides: Vec<Override>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Override {
    pub tool: String,
    pub rule_id: String,
    pub fail_on: Level,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Anchor {
    Hash(String),
    Exact(u32, u32, String),
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    tool: String,
    rule_id: String,
    path: String,
    anchor: Anchor,
}

#[derive(Debug, Default)]
pub struct Snapshot {
    tools: BTreeMap<String, (Option<String>, Option<String>)>,
    findings: BTreeMap<Key, Finding>,
    duplicates: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub level: Level,
    pub line: u32,
    pub column: u32,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    New,
    Escalated,
    Reduced,
    Unchanged,
    Resolved,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Review {
    pub tool: String,
    pub rule_id: String,
    pub path: String,
    pub line_hash: Option<String>,
    pub before: Option<Finding>,
    pub after: Option<Finding>,
    pub change: Change,
    pub threshold: Level,
    pub blocks: bool,
}

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
pub struct Summary {
    pub base_count: usize,
    pub head_count: usize,
    pub base_duplicates: usize,
    pub head_duplicates: usize,
    pub new: usize,
    pub escalated: usize,
    pub reduced: usize,
    pub unchanged: usize,
    pub resolved: usize,
    pub blockers: usize,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Report {
    pub passed: bool,
    pub fail_on: Level,
    pub tools: Vec<String>,
    pub summary: Summary,
    pub findings: Vec<Review>,
}

fn thresholds<'a>(
    policy: &'a Policy,
    base: &Snapshot,
) -> Result<BTreeMap<(&'a str, &'a str), Level>, String> {
    if policy.fail_on == Level::None {
        return Err("fail_on must be note, warning or error".into());
    }
    let mut required = BTreeSet::new();
    for tool in &policy.required_tools {
        if !base.tools.contains_key(tool) || !required.insert(tool) {
            return Err(format!("missing or repeated required tool {tool:?}"));
        }
    }
    let mut levels = BTreeMap::new();
    for rule in &policy.overrides {
        if !base.tools.contains_key(&rule.tool)
            || rule.rule_id.trim().is_empty()
            || rule.fail_on == Level::None
        {
            return Err("invalid rule override or missing tool".into());
        }
        let key = (rule.tool.as_str(), rule.rule_id.as_str());
        if levels.insert(key, rule.fail_on).is_some() {
            return Err(format!("duplicate override for {key:?}"));
        }
    }
    Ok(levels)
}

/// Compare normalized findings. A level increase is actionable even if the old
/// level already exceeded the threshold. Existing debt never offsets new issues.
pub fn compare(base: &Snapshot, head: &Snapshot, policy: &Policy) -> Result<Report, String> {
    if base.tools.is_empty() || base.tools != head.tools {
        return Err("base and head must contain the same nonempty tool set and versions".into());
    }
    let overrides = thresholds(policy, base)?;
    let mut summary = Summary {
        base_count: base.findings.len(),
        head_count: head.findings.len(),
        base_duplicates: base.duplicates,
        head_duplicates: head.duplicates,
        ..Summary::default()
    };
    let keys: BTreeSet<_> = base.findings.keys().chain(head.findings.keys()).collect();
    let mut findings = Vec::with_capacity(keys.len());
    for key in keys {
        let before = base.findings.get(key);
        let after = head.findings.get(key);
        let change = match (before, after) {
            (None, Some(_)) => Change::New,
            (Some(_), None) => Change::Resolved,
            (Some(a), Some(b)) if b.level > a.level => Change::Escalated,
            (Some(a), Some(b)) if b.level < a.level => Change::Reduced,
            (Some(_), Some(_)) => Change::Unchanged,
            (None, None) => unreachable!("key comes from the union"),
        };
        match change {
            Change::New => summary.new += 1,
            Change::Escalated => summary.escalated += 1,
            Change::Reduced => summary.reduced += 1,
            Change::Unchanged => summary.unchanged += 1,
            Change::Resolved => summary.resolved += 1,
        }
        let threshold = *overrides
            .get(&(key.tool.as_str(), key.rule_id.as_str()))
            .unwrap_or(&policy.fail_on);
        let blocks = matches!(change, Change::New | Change::Escalated)
            && after.is_some_and(|f| f.level >= threshold);
        summary.blockers += usize::from(blocks);
        findings.push(Review {
            tool: key.tool.clone(),
            rule_id: key.rule_id.clone(),
            path: key.path.clone(),
            line_hash: match &key.anchor {
                Anchor::Hash(h) => Some(h.clone()),
                Anchor::Exact(..) => None,
            },
            before: before.cloned(),
            after: after.cloned(),
            change,
            threshold,
            blocks,
        });
    }
    findings.sort_by_key(|r| (!r.blocks, r.change));
    Ok(Report {
        passed: summary.blockers == 0,
        fail_on: policy.fail_on,
        tools: base.tools.keys().cloned().collect(),
        summary,
        findings,
    })
}

#[cfg(test)]
mod tests;

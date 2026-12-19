use super::{uri, Anchor, Finding, Key, Level, Snapshot};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};
use std::collections::{btree_map::Entry, BTreeMap};

// Optional means absent. Do not let an explicit null silently enable a default.
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
struct Log {
    version: String,
    runs: Vec<Run>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Run {
    tool: Tool,
    results: Vec<ResultRow>,
    #[serde(default)]
    invocations: Vec<Invocation>,
    #[serde(default, deserialize_with = "present")]
    external_property_file_references: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Invocation {
    execution_successful: bool,
}

#[derive(Deserialize)]
struct Tool {
    driver: Driver,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Driver {
    name: String,
    #[serde(default, deserialize_with = "present")]
    version: Option<String>,
    #[serde(default, deserialize_with = "present")]
    semantic_version: Option<String>,
    #[serde(default)]
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Rule {
    id: String,
    #[serde(default)]
    default_configuration: Configuration,
}

#[derive(Deserialize, Default)]
struct Configuration {
    #[serde(default)]
    level: Level,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResultRow {
    #[serde(default, deserialize_with = "present")]
    rule_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    rule_index: Option<i64>,
    #[serde(default, deserialize_with = "present")]
    rule: Option<IgnoredAny>,
    #[serde(default, deserialize_with = "present")]
    level: Option<Level>,
    #[serde(default, deserialize_with = "present")]
    kind: Option<String>,
    message: Message,
    locations: Vec<Location>,
    #[serde(default)]
    partial_fingerprints: Fingerprints,
    #[serde(default)]
    suppressions: Vec<IgnoredAny>,
    #[serde(default, deserialize_with = "present")]
    baseline_state: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Fingerprints {
    #[serde(default, deserialize_with = "present")]
    primary_location_line_hash: Option<String>,
}

#[derive(Deserialize)]
struct Message {
    text: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Location {
    physical_location: Physical,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Physical {
    artifact_location: Artifact,
    region: Region,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Artifact {
    uri: String,
    #[serde(default, deserialize_with = "present")]
    uri_base_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Region {
    start_line: u32,
    #[serde(default, deserialize_with = "present")]
    start_column: Option<u32>,
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control)
}

impl ResultRow {
    fn normalize(
        self,
        tool: &Driver,
        rules: &BTreeMap<&str, Level>,
    ) -> Result<(Key, Finding), String> {
        if self.kind.as_deref().is_some_and(|k| k != "fail")
            || !self.suppressions.is_empty()
            || self.baseline_state.as_deref() == Some("absent")
            || self.rule.is_some()
        {
            return Err("expected an active, unsuppressed driver finding".into());
        }
        let id = match self.rule_index {
            None | Some(-1) => self.rule_id.ok_or("missing ruleId or ruleIndex")?,
            Some(index) => {
                let i = usize::try_from(index).map_err(|_| "negative ruleIndex")?;
                let rule = tool.rules.get(i).ok_or("ruleIndex out of bounds")?;
                if self.rule_id.is_some_and(|id| id != rule.id) {
                    return Err("ruleId and ruleIndex disagree".into());
                }
                rule.id.clone()
            }
        };
        if !valid_name(&id) || self.message.text.trim().is_empty() {
            return Err("missing rule ID or message text".into());
        }
        let location = self
            .locations
            .into_iter()
            .next()
            .ok_or("missing primary location")?;
        let Physical {
            artifact_location: file,
            region,
        } = location.physical_location;
        if file
            .uri_base_id
            .as_deref()
            .is_some_and(|id| id != "%SRCROOT%")
        {
            return Err("unsupported uriBaseId".into());
        }
        let path = uri::path(&file.uri)?;
        let line = region.start_line;
        let column = region.start_column.unwrap_or(1);
        if line == 0 || column == 0 {
            return Err("line and column must be positive".into());
        }
        let message = self.message.text;
        let anchor = match self.partial_fingerprints.primary_location_line_hash {
            Some(h) if valid_name(&h) => Anchor::Hash(h),
            Some(_) => return Err("invalid primaryLocationLineHash".into()),
            None => Anchor::Exact(line, column, message.clone()),
        };
        let level = self
            .level
            .or_else(|| rules.get(id.as_str()).copied())
            .unwrap_or_default();
        let key = Key {
            tool: tool.name.clone(),
            rule_id: id,
            path,
            anchor,
        };
        Ok((
            key,
            Finding {
                level,
                line,
                column,
                message,
            },
        ))
    }
}

impl Snapshot {
    fn insert(&mut self, key: Key, finding: Finding) -> Result<(), String> {
        match self.findings.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(finding);
            }
            Entry::Occupied(mut slot) => {
                let old = slot.get();
                if (old.line, old.column) != (finding.line, finding.column) {
                    return Err("same fingerprint at distinct positions in one run".into());
                }
                self.duplicates += 1;
                if finding.level > old.level
                    || (finding.level == old.level && finding.message < old.message)
                {
                    slot.insert(finding);
                }
            }
        }
        Ok(())
    }

    fn add_run(&mut self, run: Run) -> Result<(), String> {
        if run.invocations.iter().any(|i| !i.execution_successful)
            || run.external_property_file_references.is_some()
        {
            return Err("failed invocation or external properties".into());
        }
        let driver = run.tool.driver;
        if !valid_name(&driver.name) || self.tools.contains_key(&driver.name) {
            return Err("missing or duplicate driver name".into());
        }
        let mut rules = BTreeMap::new();
        for rule in &driver.rules {
            if !valid_name(&rule.id)
                || rules
                    .insert(rule.id.as_str(), rule.default_configuration.level)
                    .is_some()
            {
                return Err("invalid or duplicate driver rule".into());
            }
        }
        for (index, row) in run.results.into_iter().enumerate() {
            let item = row
                .normalize(&driver, &rules)
                .and_then(|(key, finding)| self.insert(key, finding));
            item.map_err(|err| format!("result {index}: {err}"))?;
        }
        self.tools
            .insert(driver.name, (driver.version, driver.semantic_version));
        Ok(())
    }
}

/// Read the supported SARIF 2.1.0 profile. An explicit empty results array is
/// a clean run. A missing report or results array is an input failure.
pub fn parse(bytes: &[u8]) -> Result<Snapshot, String> {
    let mut data = bytes;
    while let Some(rest) = data.strip_prefix(b"\xef\xbb\xbf") {
        data = rest;
    }
    let log: Log = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    if log.version != "2.1.0" || log.runs.is_empty() {
        return Err("expected SARIF 2.1.0 with at least one run".into());
    }
    let mut snapshot = Snapshot::default();
    for (i, run) in log.runs.into_iter().enumerate() {
        snapshot
            .add_run(run)
            .map_err(|err| format!("run {i}: {err}"))?;
    }
    Ok(snapshot)
}

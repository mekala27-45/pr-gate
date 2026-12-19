//! Emit a minimal, self-contained SARIF log containing only blocking findings.
use crate::{Change, Report};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt::Write;

fn encode(text: &str, keep_slashes: bool) -> String {
    let mut result = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) || (keep_slashes && b == b'/') {
            result.push(char::from(b));
        } else {
            write!(result, "%{b:02X}").expect("writing to a String");
        }
    }
    result
}

/// Each tool gets its own rule namespace. No implementation-specific input
/// metadata, source snippets or environment variables are copied to the log.
pub fn to_sarif(report: &Report) -> Value {
    let mut rules = Vec::new();
    let mut indexes = BTreeMap::new();
    let mut results = Vec::new();
    for item in report.findings.iter().filter(|r| r.blocks) {
        let Some(head) = &item.after else { continue };
        let id = format!(
            "{}/{}",
            encode(&item.tool, false),
            encode(&item.rule_id, false)
        );
        let index = indexes.entry(id.clone()).or_insert_with(|| {
            let index = rules.len();
            rules.push(json!({"id":id,"shortDescription":{"text":format!("{} / {}", item.tool, item.rule_id)}}));
            index
        });
        let mut result = json!({
            "ruleId": id, "ruleIndex": *index, "level": head.level,
            "baselineState": if item.change == Change::New { "new" } else { "updated" },
            "message": {"text": head.message},
            "locations": [{"physicalLocation": {
                "artifactLocation":{"uri": encode(&item.path,true)},
                "region":{"startLine":head.line,"startColumn":head.column}
            }}],
            "properties": {
                "sourceTool": item.tool, "sourceRule": item.rule_id,
                "change": item.change, "threshold":item.threshold,
                "previousLevel": item.before.as_ref().map(|f| f.level)
            }
        });
        if let Some(hash) = &item.line_hash {
            result["partialFingerprints"] = json!({"primaryLocationLineHash":hash});
        }
        results.push(result);
    }
    json!({
        "$schema":"https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        "version":"2.1.0",
        "runs":[{
            "tool":{"driver":{
                "name":"pr-gate", "semanticVersion":env!("CARGO_PKG_VERSION"),
                "informationUri":"https://github.com/mekala27-45/pr-gate", "rules":rules
            }},
            "results":results,
            "properties":{"passed":report.passed,"summary":report.summary}
        }]
    })
}

use super::*;
use serde_json::{json, Value};

fn row(level: &str, line: u32) -> Value {
    json!({
        "ruleId":"R1","level":level,"message":{"text":"Example diagnostic"},
        "locations":[{"physicalLocation":{
            "artifactLocation":{"uri":"src/main.rs"},"region":{"startLine":line}
        }}],
        "partialFingerprints":{"primaryLocationLineHash":"stable:1"}
    })
}

fn log(rows: Vec<Value>) -> Value {
    json!({"version":"2.1.0","runs":[{
        "tool":{"driver":{"name":"lint","version":"1.0"}},
        "results": rows
    }]})
}

fn read(log: Value) -> Result<Snapshot, String> {
    parse(&serde_json::to_vec(&log).unwrap())
}

fn check(a: Vec<Value>, b: Vec<Value>) -> Report {
    compare(
        &read(log(a)).unwrap(),
        &read(log(b)).unwrap(),
        &Policy::default(),
    )
    .unwrap()
}

#[test]
fn clean_scan_is_distinct_from_missing_data() {
    assert!(check(vec![], vec![]).passed);
    for invalid in [
        json!({"version":"2.1.0","runs":[]}),
        json!({"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}}}]}),
        json!({"version":"2.0.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[]}]}),
    ] {
        assert!(read(invalid).is_err());
    }
    assert!(parse(b"{").is_err());
}

#[test]
fn moving_a_fingerprinted_result_is_not_a_regression() {
    let report = check(vec![row("error", 1)], vec![row("error", 45)]);
    assert!(report.passed);
    assert_eq!(report.summary.unchanged, 1);
    assert_eq!(report.findings[0].after.as_ref().unwrap().line, 45);
}

#[test]
fn escalation_can_block_an_existing_warning() {
    let r = check(vec![row("warning", 3)], vec![row("error", 3)]);
    assert!(!r.passed);
    assert_eq!(r.summary.escalated, 1);
    assert_eq!(r.summary.blockers, 1);
}

#[test]
fn threshold_is_inclusive() {
    for (level, pass) in [
        ("none", true),
        ("note", true),
        ("warning", false),
        ("error", false),
    ] {
        assert_eq!(check(vec![], vec![row(level, 1)]).passed, pass);
    }
}

#[test]
fn reduction_and_resolution_do_not_block() {
    let r = check(vec![row("error", 10)], vec![row("warning", 9)]);
    assert!(r.passed);
    assert_eq!(r.summary.reduced, 1);
    assert_eq!(check(vec![row("error", 2)], vec![]).summary.resolved, 1);
}

#[test]
fn fallback_uses_position_and_message() {
    let mut a = row("error", 3);
    a.as_object_mut().unwrap().remove("partialFingerprints");
    assert!(check(vec![a.clone()], vec![a.clone()]).passed);
    for key in ["startLine", "startColumn"] {
        let mut b = a.clone();
        b["locations"][0]["physicalLocation"]["region"][key] = json!(4);
        let r = check(vec![a.clone()], vec![b]);
        assert_eq!(
            (r.summary.new, r.summary.resolved, r.summary.blockers),
            (1, 1, 1)
        );
    }
    let mut b = a.clone();
    b["message"]["text"] = json!("Another finding");
    assert!(!check(vec![a], vec![b]).passed);
}

#[test]
fn paths_and_rule_ids_are_part_of_identity() {
    let a = row("warning", 2);
    let mut b = a.clone();
    b["ruleId"] = json!("R2");
    let mut c = a.clone();
    c["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = json!("src/a.rs");
    assert_eq!(check(vec![a], vec![b, c]).summary.blockers, 2);
}

#[test]
fn duplicate_order_never_hides_a_blocker() {
    let mut rows = vec![row("note", 2), row("error", 2), row("warning", 2)];
    let r = check(vec![], rows.clone());
    rows.reverse();
    assert_eq!(check(vec![], rows), r);
    assert_eq!(r.summary.head_duplicates, 2);
    assert_eq!(r.summary.blockers, 1);
    assert_eq!(r.findings[0].after.as_ref().unwrap().level, Level::Error);
}

#[test]
fn fingerprint_collision_is_ambiguous() {
    assert!(read(log(vec![row("error", 2), row("error", 3)])).is_err());
}

#[test]
fn bad_tool_coverage_or_version_fails() {
    let mut a = log(vec![]);
    let base = read(a.clone()).unwrap();
    a["runs"][0]["tool"]["driver"]["version"] = json!("2.0");
    let head = read(a.clone()).unwrap();
    assert!(compare(&base, &head, &Policy::default()).is_err());
    let extra = a["runs"][0].clone();
    a["runs"].as_array_mut().unwrap().push(extra);
    assert!(read(a.clone()).is_err());
    a["runs"][1]["tool"]["driver"]["name"] = json!("other");
    assert!(compare(&read(a).unwrap(), &head, &Policy::default()).is_err());
}

#[test]
fn reject_incomplete_and_external_runs() {
    let mut a = log(vec![]);
    a["runs"][0]["invocations"] = json!([{"executionSuccessful":false}]);
    assert!(read(a.clone()).is_err());
    a["runs"][0]["invocations"] = json!([{"executionSuccessful":true}]);
    a["runs"][0]["externalPropertyFileReferences"] = json!({});
    assert!(read(a).is_err());
}

#[test]
fn invalid_results_fail_instead_of_disappearing() {
    for (key, value) in [
        ("locations", json!([])),
        ("level", json!("high")),
        ("level", Value::Null),
        ("kind", json!("pass")),
        ("baselineState", json!("absent")),
        ("suppressions", json!([{"kind":"inSource"}])),
        ("partialFingerprints", json!({"primaryLocationLineHash":""})),
        ("ruleIndex", json!(0)),
        ("message", json!({"text":" "})),
    ] {
        let mut bad = row("error", 2);
        bad[key] = value;
        assert!(read(log(vec![bad])).is_err(), "{key}");
    }
    assert!(read(log(vec![row("note", 0)])).is_err());
}

#[test]
fn rule_defaults_and_index_validation() {
    let mut item = row("note", 1);
    item.as_object_mut().unwrap().remove("level");
    let mut a = log(vec![item]);
    assert_eq!(
        read(a.clone())
            .unwrap()
            .findings
            .values()
            .next()
            .unwrap()
            .level,
        Level::Warning
    );
    a["runs"][0]["tool"]["driver"]["rules"] =
        json!([{"id":"R1","defaultConfiguration":{"level":"error"}}]);
    a["runs"][0]["results"][0]["ruleIndex"] = json!(0);
    assert_eq!(
        read(a.clone())
            .unwrap()
            .findings
            .values()
            .next()
            .unwrap()
            .level,
        Level::Error
    );
    a["runs"][0]["results"][0]["ruleId"] = json!("foreign");
    assert!(read(a).is_err());
}

#[test]
fn required_tools_and_overrides_are_exact() {
    let a = read(log(vec![])).unwrap();
    let b = read(log(vec![row("note", 1)])).unwrap();
    let mut policy = Policy::default();
    policy.required_tools.push("missing".into());
    assert!(compare(&a, &b, &policy).is_err());
    policy.required_tools.clear();
    for _ in 0..2 {
        policy.overrides.push(Override {
            tool: "lint".into(),
            rule_id: "R1".into(),
            fail_on: Level::Note,
        });
        if policy.overrides.len() == 1 {
            assert!(!compare(&a, &b, &policy).unwrap().passed);
        }
    }
    assert!(compare(&a, &b, &policy).is_err());
}

#[test]
fn paths_decode_once() {
    assert_eq!(uri::path("./src/a%20b/%23c").unwrap(), "src/a b/#c");
    assert_eq!(uri::path("src\\file.rs").unwrap(), "src/file.rs");
    assert_eq!(uri::path("a%252Fb").unwrap(), "a%2Fb");
    for invalid in [
        "",
        "/x",
        "C:\\x",
        "file:///x",
        "a/../b",
        "%2e%2e/x",
        "%2f",
        "%5C",
        "%00",
        "%",
        "%zz",
        "a#b",
        "a?b",
        "a//b",
        "%FF",
    ] {
        assert!(uri::path(invalid).is_err(), "{invalid}");
    }
}

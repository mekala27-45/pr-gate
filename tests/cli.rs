use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Output, Stdio};

const BASE: &str = "examples/base.sarif";
const HEAD: &str = "examples/head.sarif";
const POLICY: &str = "examples/policy.json";

fn run(args: &[&str], stdin: &[u8], code: i32) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pr-gate"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !stdin.is_empty() {
        child.stdin.take().unwrap().write_all(stdin).unwrap();
    }
    let result = child.wait_with_output().unwrap();
    assert_eq!(
        result.status.code(),
        Some(code),
        "{args:?} {}",
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

fn json_out(args: &[&str], code: i32) -> Value {
    serde_json::from_slice(&run(args, &[], code).stdout).unwrap()
}

#[test]
fn review_reconciles_the_full_union() {
    let r = json_out(&[BASE, HEAD, "--config", POLICY], 1);
    assert_eq!(
        r["summary"],
        json!({
            "base_count":6, "head_count":7, "base_duplicates":0, "head_duplicates":1,
            "new":3,"escalated":1,"unchanged":2,"resolved":2,"reduced":1,"blockers":3
        })
    );
    assert_eq!(r["findings"].as_array().unwrap().len(), 9);
    assert_eq!(r["passed"], false);
}

#[test]
fn blockers_reference_their_own_rules() {
    let report = json_out(&[BASE, HEAD, "--format", "sarif"], 1);
    assert_eq!(report["version"], "2.1.0");
    let run = &report["runs"][0];
    let hits = run["results"].as_array().unwrap();
    assert_eq!(hits.len(), 3);
    for hit in hits {
        let idx = hit["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(run["tool"]["driver"]["rules"][idx]["id"], hit["ruleId"]);
        assert!(
            hit["locations"][0]["physicalLocation"]["region"]["startLine"]
                .as_u64()
                .unwrap()
                > 0
        );
    }
    assert_eq!(hits[2]["baselineState"], "updated");
    assert_eq!(hits[2]["properties"]["previousLevel"], "note");
}

#[test]
fn no_regressions_emit_an_empty_run() {
    let r = json_out(&[HEAD, HEAD, "--format", "sarif"], 0);
    assert_eq!(r["runs"][0]["results"], json!([]));
    assert_eq!(r["runs"][0]["tool"]["driver"]["rules"], json!([]));
}

#[test]
fn utf8_input_from_either_stream_matches_files() {
    let prefix = b"\xef\xbb\xbf\xef\xbb\xbf";
    let expected = run(&[BASE, HEAD], &[], 1);
    let a = [prefix.as_slice(), include_bytes!("../examples/base.sarif")].concat();
    let b = [prefix.as_slice(), include_bytes!("../examples/head.sarif")].concat();
    assert_eq!(run(&["-", HEAD], &a, 1).stdout, expected.stdout);
    assert_eq!(run(&[BASE, "-"], &b, 1).stdout, expected.stdout);
}

#[test]
fn invalid_inputs_are_never_treated_as_a_policy_decision() {
    for args in [
        vec![],
        vec!["-", "-"],
        vec![BASE, HEAD, "--config", BASE],
        vec![BASE, "missing.sarif"],
        vec![BASE, HEAD, "--out"],
        vec![BASE, HEAD, "--format", "txt"],
        vec![BASE, HEAD, "--unknown"],
        vec![BASE, HEAD, "--config", POLICY, "--config", POLICY],
    ] {
        let out = run(&args, &[], 2);
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
    }
    assert!(run(&[BASE, "-"], b"{}", 2).stdout.is_empty());
}

#[test]
fn output_is_written_even_when_blocked_and_never_overwritten() {
    let path = std::env::temp_dir().join(format!("gate-{}.json", std::process::id()));
    let name = path.to_str().unwrap();
    assert!(run(&[BASE, HEAD, "--out", name], &[], 1).stdout.is_empty());
    assert!(run(&[HEAD, HEAD, "--out", name], &[], 2).stdout.is_empty());
    assert_eq!(
        std::fs::read(&path).unwrap(),
        run(&[BASE, HEAD], &[], 1).stdout
    );
    std::fs::remove_file(path).unwrap();
}

#[test]
fn sarif_escapes_path_bytes_and_separates_tools() {
    let mut head: Value = serde_json::from_str(include_str!("../examples/head.sarif")).unwrap();
    let mut r = head["runs"][0]["results"][0].clone();
    r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = json!("src/a%23b%20c.rs");
    r.as_object_mut().unwrap().remove("ruleIndex");
    for tool in head["runs"].as_array_mut().unwrap() {
        tool["results"] = json!([r]);
    }
    let data = run(
        &[BASE, "-", "--format", "sarif"],
        &serde_json::to_vec(&head).unwrap(),
        1,
    );
    let v: Value = serde_json::from_slice(&data.stdout).unwrap();
    let hits = &v["runs"][0]["results"];
    assert_ne!(hits[0]["ruleId"], hits[1]["ruleId"]);
    assert_eq!(
        hits[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/a%23b%20c.rs"
    );
}

#[test]
fn html_keeps_scanner_text_inert() {
    let head = include_str!("../examples/head.sarif").replace(
        "Pin the checkout action",
        "</script><script>alert(1)</script>",
    );
    let out = run(&[BASE, "-", "--format", "html"], head.as_bytes(), 1);
    let page = String::from_utf8(out.stdout).unwrap();
    assert!(!page.contains("<script>alert(1)"));
    let payload = page
        .split_once("id=\"data\">")
        .unwrap()
        .1
        .split_once("</script>")
        .unwrap()
        .0;
    let data: Value = serde_json::from_str(payload).unwrap();
    assert!(data
        .to_string()
        .contains("</script><script>alert(1)</script>"));
}

#[test]
fn version_and_help_work_without_files() {
    for flag in ["--help", "--version"] {
        let out = run(&[flag], &[], 0);
        assert!(String::from_utf8(out.stdout).unwrap().contains("pr-gate"));
    }
}

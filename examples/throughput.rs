//! Five comparisons of the same parsed snapshots, excluding JSON and I/O.
use pr_gate::{compare, parse, Policy, Snapshot};
use serde_json::json;
use std::time::Instant;

fn snapshot(head: bool) -> Snapshot {
    let rows: Vec<_> = (0..25_000)
        .map(|i| {
            let level = if head && i % 10 == 0 { "error" } else { "note" };
            json!({
                "ruleId":"rule","message":{"text":"Review policy"},"level":level,
                "locations":[{"physicalLocation":{
                    "artifactLocation":{"uri":format!("src/mod{}.rs",i%100)},
                    "region":{"startLine":i+1+u32::from(head)}
                }}],
                "partialFingerprints":{"primaryLocationLineHash":format!("{i:08x}:1")}
            })
        })
        .collect();
    let report = json!({"version":"2.1.0","runs":[{
        "tool":{"driver":{"name":"lint"}},"results":rows
    }]});
    parse(&serde_json::to_vec(&report).unwrap()).unwrap()
}

fn main() {
    let (base, head) = (snapshot(false), snapshot(true));
    let mut times = Vec::new();
    for _ in 0..5 {
        let start = Instant::now();
        let report = compare(&base, &head, &Policy::default()).unwrap();
        times.push(start.elapsed());
        assert_eq!(report.summary.blockers, 2500);
        assert_eq!(report.summary.unchanged, 22500);
    }
    times.sort_unstable();
    println!(
        "BENCH 25000 pairs, 2500 escalations, median_ms={:.2}",
        times[2].as_secs_f64() * 1000.0
    );
}

# pr-gate

[![CI](https://github.com/mekala27-45/pr-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/mekala27-45/pr-gate/actions/workflows/ci.yml)

A pull request fixes two findings, adds three and raises one from a note to an error. A count comparison shows one extra finding. I want the reviewer to see exactly which changes should hold up the merge.

`pr-gate` compares two SARIF 2.1.0 reports locally. It blocks **new or escalated findings** at or above a configurable severity. Existing debt stays visible. Fixes never cancel out a regression.

![Offline review showing the gate decision and the reason for each blocker](docs/preview.png)

## Try it

Install Rust using rustup. The repository pins Rust 1.90.0. The example uses two synthetic scanners and runs offline once Cargo has fetched the dependencies.

```sh
git clone https://github.com/mekala27-45/pr-gate.git
cd pr-gate
cargo test --locked --all-targets
cargo run --locked -- examples/base.sarif examples/base.sarif
```

The first comparison passes. These two commands each **exit 1 by design** and write their output before returning. Open `review.html` in a browser to inspect the decisions.

```sh
cargo run --locked -- examples/base.sarif examples/head.sarif --config examples/policy.json --format html --out review.html
cargo run --locked -- examples/base.sarif examples/head.sarif --config examples/policy.json --format sarif --out blockers.sarif
```

| Exit | Meaning | Output |
| --- | --- | --- |
| 0 | Pass | Full review or a SARIF run with zero results |
| 1 | Block | Full review or just the findings that blocked the merge |
| 2 | Gate failed to run | Diagnostic on stderr. Treat the check as failed. |

The default format is JSON on stdout. Use `-` for one input stream. `--out` requires a new file. Both JSON and HTML include scanner messages and file paths. Review them before sharing.

### Example result

The [base](examples/base.sarif) has six distinct findings. The [candidate](examples/head.sarif) has seven after collapsing one duplicate. The CLI returns this summary.

```json
{
  "base_count": 6,
  "head_count": 7,
  "base_duplicates": 0,
  "head_duplicates": 1,
  "new": 3,
  "escalated": 1,
  "reduced": 1,
  "unchanged": 2,
  "resolved": 2,
  "blockers": 3
}
```

| Rule | Base | Head | Decision |
| --- | --- | --- | --- |
| `PackageAudit/package-source` | Absent | Warning | Block |
| `PipelineLint/pin-action` | Absent | Error | Block |
| `PipelineLint/limit-permissions` | Note | Error | Block |
| `PipelineLint/set-timeout` | Absent | Note | Pass |
| `PipelineLint/pin-image` | Warning on line 4 | Warning on line 10 | Pass |

## Policy

The default threshold is `warning`. [examples/policy.json](examples/policy.json) also requires two named tools and sets a rule-specific threshold for `pin-action`. An override applies only to that exact tool and rule pair. Choose `note`, `warning` or `error`. Input severities are ordered `none < note < warning < error`.

In CI I keep the gate binary, policy, base scan and scanner configuration under trusted control. I generate the head scan for the exact revision being reviewed. Use the same scanner versions and file coverage for both runs. A matching tool name alone cannot prove scan completeness.

For a required check, let the process exit code reach the CI runner. If you also archive the review on failure, use a separate upload step with `if: always()`.

### Compare two Ruff scans

The [Ruff adapter](examples/ruff_snapshot.py) runs a fixed set of lint checks on a local checkout and makes artifact URIs relative to its root. With Python and Ruff 0.14.10 installed, run the following from this repository, where `../base` and `../head` are two checkouts of the same project.

```sh
python examples/ruff_snapshot.py ../base base.sarif
python examples/ruff_snapshot.py ../head head.sarif
cargo run --locked -- base.sarif head.sarif --format sarif --out changes.sarif
```

The [integration test](verification/ruff_check.py) builds both inputs in temporary directories. It keeps the first unused import and adds another on line 2. Only the new import blocks.

## How matching works

1. [Parse](src/input.rs) one run per driver name. Require a nonempty run list, an explicit results array and matching tool names and declared versions. Reject unsuccessful invocations. Resolve levels from the result, its driver rule or the default of `warning`.
2. [Normalize](src/uri.rs) the first physical location to a case-sensitive repository-relative path. Decode percent escapes once and normalize backslashes. Reject absolute paths, traversal, ambiguous separators and unsupported URI bases.
3. [Compare](src/lib.rs) by tool, rule ID, path and `partialFingerprints.primaryLocationLineHash`. Without a hash, match the exact line, column and message. A moved finding without a hash can appear as resolved plus new. File renames also change identity.
4. Keep the highest level for duplicate keys at the same position. Reject a hash collision at different positions within one scan. Report new, escalated, reduced, unchanged and resolved findings. Stable ordering makes output independent of result order.
5. [Export](src/sarif.rs) blocking findings with separate rule namespaces for each scanner and the candidate's location. The export is a filtered view. Always use the original full scans as the next comparison inputs.

The comparison uses ordered maps and takes O(n log n) time for fixed-size keys. Both snapshots and the review are held in memory. The CLI caps each input report at 32 MiB and configuration at 64 KiB.

### Supported SARIF profile

Use a full, unsuppressed run per tool with `message.text`, a driver `ruleId` or valid `ruleIndex`, and a primary physical URI with a positive `startLine`. Column defaults to 1. A missing URI base or `%SRCROOT%` means the repository root. Supply an explicit empty results array for a clean scan.

The parser handles this subset of [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html). External properties, extension rule references, suppressed results, absent tombstones and non-failure kinds are unsupported. Only the primary location participates in the decision. This tool compares supplied reports and cannot verify the behavior of a scanner.

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo run --locked --release --example throughput
```

The benchmark measures five comparisons of 25,000 parsed finding pairs with 2,500 severity increases. The median was 40.81 ms on [one Linux runner](https://github.com/mekala27-45/pr-gate/actions/runs/50509656575). It excludes scanner execution, parsing and serialization. Timing varies by machine.

[CI](.github/workflows/ci.yml) runs the Rust tests on Linux and Windows, checks PowerShell 5.1 input and exit codes, [validates the SARIF examples and exports](verification/schema.py) against the pinned OASIS schema, and [checks the decisions](verification/oracle.py) on 100 randomized pairs and their shuffled replays. [Chrome checks](verification/report.py) cover desktop and mobile layouts. The `pr-review` artifact contains the JSON, SARIF, HTML and screenshot for the example.

"""Compare pr-gate with an independent severity table on randomized snapshots."""
from collections import Counter
import json
from pathlib import Path
from random import Random
import subprocess
import sys
import tempfile

LEVELS = ["none", "note", "warning", "error"]


def document(levels, rng):
    results = []
    for n, values in levels.items():
        line = rng.randrange(1, 250)
        for level in values:
            results.append({
                "ruleId": f"rule-{n % 3}", "level": LEVELS[level],
                "message": {"text": f"sample {n}"},
                "partialFingerprints": {"primaryLocationLineHash": f"id-{n}"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f"src/{n % 7}.rs"},
                    "region": {"startLine": line},
                }}],
            })
    rng.shuffle(results)
    return {"version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": "lint"}}, "results": results}
    ]}


def expected(base, head, threshold):
    table = {}
    for n in set(base) | set(head):
        old, new = max(base.get(n, [-1])), max(head.get(n, [-1]))
        change = ("resolved" if new < 0 else "new" if old < 0 else
                  "unchanged" if new == old else "reduced" if new < old else "escalated")
        cutoff = 3 if n % 3 == 1 else threshold
        table[f"id-{n}"] = (change, new >= cutoff and new > old)
    return table


def main(binary):
    rng = Random(607)
    tested = 0
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        a, b, config = (root / p for p in ("base.sarif", "head.sarif", "policy.json"))
        for _ in range(100):
            cutoff = rng.randint(1, 3)
            policy = {
                "fail_on": LEVELS[cutoff],
                "overrides": [{"tool": "lint", "rule_id": "rule-1", "fail_on": "error"}],
            }
            config.write_text(json.dumps(policy), encoding="utf-8")
            count = rng.randrange(0, 120)
            sets = [{i: rng.choices(range(4), k=rng.choice([1, 1, 1, 2]))
                     for i in range(count) if rng.random() < 0.8} for _ in range(2)]
            truth = expected(*sets, cutoff)
            blockers = sum(block for _, block in truth.values())
            tested += len(truth)
            docs = [document(values, rng) for values in sets]

            def execute():
                for path, doc in zip((a, b), docs):
                    path.write_text(json.dumps(doc), encoding="utf-8")
                out = subprocess.run([binary, a, b, "--config", config],
                                     capture_output=True, timeout=10)
                assert out.returncode == int(blockers > 0), out.stderr
                return out.stdout

            raw = execute()
            review = json.loads(raw)
            assert review["passed"] == (blockers == 0)
            assert review["summary"]["blockers"] == blockers
            assert len(review["findings"]) == len(truth)
            assert {r["line_hash"]: (r["change"], r["blocks"])
                    for r in review["findings"]} == truth
            counts = Counter(kind for kind, _ in truth.values())
            for name in ("new", "unchanged", "reduced", "resolved", "escalated"):
                assert review["summary"][name] == counts[name]
            for doc in docs:
                rng.shuffle(doc["runs"][0]["results"])
            assert execute() == raw
    print(f"ORACLE 100 comparisons, {tested} finding decisions, 100 shuffled replays passed")


if __name__ == "__main__":
    main(sys.argv[1])

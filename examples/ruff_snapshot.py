"""Export Ruff SARIF for one local checkout with repository-relative URIs."""

import json
from pathlib import Path
import subprocess
import sys


def snapshot(root):
    result = subprocess.run(
        [sys.executable, "-m", "ruff", "check", "--isolated", "--no-cache",
         "--exit-zero", "--select", "F401,F821", "--output-format", "sarif", "."],
        cwd=root, check=True, stdout=subprocess.PIPE,
    )
    log = json.loads(result.stdout)
    prefix = root.resolve().as_uri().rstrip("/") + "/"
    for run in log["runs"]:
        for hit in run["results"]:
            for location in hit["locations"]:
                artifact = location["physicalLocation"]["artifactLocation"]
                uri = artifact["uri"]
                if uri.startswith(prefix):
                    artifact["uri"] = uri[len(prefix):]
                elif uri.startswith("file:"):
                    raise ValueError("Ruff reported a file outside the checkout")
    return log


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: python ruff_snapshot.py CHECKOUT OUTPUT.sarif")
    report = snapshot(Path(sys.argv[1]).resolve(strict=True))
    with Path(sys.argv[2]).open("x", encoding="utf-8", newline="\n") as out:
        json.dump(report, out, indent=2)
        out.write("\n")

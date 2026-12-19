"""Use a real linter on two tiny synthetic revisions. Never import either file."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main(binary):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        checkout = root / "example repo"
        checkout.mkdir()
        source = checkout / "worker.py"
        base, head = root / "a.sarif", root / "b.sarif"
        for path, code in [(base, "import os\n"), (head, "import os\nimport sys\n")]:
            source.write_text(code, encoding="utf-8")
            subprocess.run([sys.executable, "examples/ruff_snapshot.py", checkout, path],
                           check=True, timeout=25)
        for candidate, status in [(base, 0), (head, 1)]:
            out = subprocess.run([binary, base, candidate], capture_output=True, timeout=15)
            assert out.returncode == status, (out.returncode, out.stderr)
            report = json.loads(out.stdout)
            assert report["summary"]["unchanged"] == 1, report["summary"]
            assert report["summary"]["blockers"] == status, report["summary"]
            if status:
                hit = report["findings"][0]
                assert hit["path"] == "worker.py" and hit["rule_id"] == "F401"
                assert hit["after"]["line"] == 2
        print("RUFF existing import passed, new F401 blocked on worker.py line 2")


if __name__ == "__main__":
    main(sys.argv[1])

"""Exercise the generated standalone report in Chrome at two viewport sizes."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def chrome(root, source, width, height, *args):
    command = [
        "google-chrome", "--headless", "--no-first-run", "--disable-gpu",
        "--disable-background-networking", "--hide-scrollbars",
        f"--user-data-dir={root / 'chrome'}", f"--window-size={width},{height}",
        *args, source.resolve().as_uri(),
    ]
    result = subprocess.run(command, capture_output=True, timeout=40)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace")[-1200:])
    return result.stdout.decode()


TEST = """
<script>
(() => {
  const byId = id => document.getElementById(id);
  const rows = () => document.querySelectorAll(".row");
  if (document.documentElement.scrollWidth > innerWidth) return;
  if (byId("verdict").textContent !== "BLOCKED" || rows().length !== 9) return;
  document.querySelector('[data-key="Blocking"]').click();
  if (rows().length !== 3) return;
  rows()[2].click();
  if (!byId("detail").textContent.includes("increase from note to error")) return;
  byId("tool").value = "PipelineLint";
  byId("tool").dispatchEvent(new Event("change"));
  if (rows().length !== 2) return;
  byId("query").value = "RELEASE";
  byId("query").dispatchEvent(new Event("input"));
  if (rows().length !== 1) return;
  document.querySelector('[data-key="Improved"]').click();
  if (rows().length || !byId("detail").textContent.includes("No finding")) return;
  if (!byId("download").href.startsWith("blob:")) return;
  document.body.setAttribute("data-browser-check", "passed");
})();
</script>
"""


def main(binary, output):
    from schema import run

    output = Path(output)
    expected = (output / "review.json").read_bytes()
    data = run(binary, "examples/base.sarif", "examples/head.sarif", 1, "html")
    report = output / "review.html"
    report.write_bytes(data)
    html = data.decode()
    embedded = html.split('id="data">', 1)[1].split("</script>", 1)[0]
    assert json.loads(embedded) == json.loads(expected)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        probe = root / "probe.html"
        probe.write_text(html.replace("</body>", TEST + "</body>"), encoding="utf-8")
        for width, height in [(1440, 940), (390, 844)]:
            dom = chrome(root, probe, width, height, "--dump-dom")
            assert 'data-browser-check="passed"' in dom, f"failed browser check at {width}px"
        screenshot = output / "preview.png"
        chrome(root, report, 1440, 940, f"--screenshot={screenshot.resolve()}")
        assert screenshot.read_bytes().startswith(b"\x89PNG\r\n")
    print("PREVIEW JSON equality, blockers, severity changes, filters and both viewport checks passed")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

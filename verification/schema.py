"""Validate the SARIF examples and exports with the OASIS 2.1.0 schema."""
import json
from pathlib import Path
import subprocess
import sys
import urllib.request

from jsonschema import Draft4Validator

REVISION = "d428b42f8d4770c02cad2978d55b17252462eb2b"
SCHEMA = (f"https://raw.githubusercontent.com/oasis-tcs/sarif-spec/{REVISION}/"
          "sarif-2.1/schema/sarif-schema-2.1.0.json")


def run(binary, base, head, code, fmt):
    command = [binary, base, head, "--config", "examples/policy.json", "--format", fmt]
    result = subprocess.run(command, capture_output=True, timeout=15)
    assert result.returncode == code, (command, result.returncode, result.stderr)
    return result.stdout


def main(binary, out):
    out = Path(out)
    out.mkdir(exist_ok=True)
    base, head = Path("examples/base.sarif"), Path("examples/head.sarif")
    with urllib.request.urlopen(SCHEMA, timeout=25) as response:
        schema = json.load(response)
    assert schema["title"].endswith("2.1.0 JSON Schema")
    Draft4Validator.check_schema(schema)
    validator = Draft4Validator(schema)
    for path in (base, head):
        validator.validate(json.loads(path.read_bytes()))
    for other, code in ((head, 1), (base, 0)):
        data = run(binary, base, other, code, "sarif")
        sarif = json.loads(data)
        validator.validate(sarif)
        hits = sarif["runs"][0]["results"]
        assert len(hits) == (3 if code else 0)
        if code:
            assert {r["ruleId"] for r in hits} == {
                "PipelineLint/pin-action", "PipelineLint/limit-permissions",
                "PackageAudit/package-source",
            }
            (out / "blockers.sarif").write_bytes(data)
    (out / "review.json").write_bytes(run(binary, base, head, 1, "json"))
    print("SCHEMA OASIS SARIF 2.1.0 passed for both inputs, pass and block outputs")


if __name__ == "__main__":
    main(*sys.argv[1:])

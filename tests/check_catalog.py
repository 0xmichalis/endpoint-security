"""Exercise the shipped catalog with inert metadata and the pinned scanner."""
import json
import os
import subprocess
import tempfile
from pathlib import Path

CATALOG = Path(__file__).resolve().parents[1] / "config/catalog.json"


def fixture(root, ecosystem, name, version):
    # Paths are fixed by the test. Even a bad feed cannot select a destination.
    if ecosystem == "npm":
        path = root / "package-lock.json"
        value = json.dumps({"lockfileVersion": 3, "packages": {f"node_modules/{name}": {"version": version}}})
    elif ecosystem == "pypi":
        path = root / "site-packages/sample.dist-info/METADATA"
        value = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n\n"
    elif ecosystem == "rubygems":
        path = root / "Gemfile.lock"
        value = f"GEM\n  remote: https://rubygems.org/\n  specs:\n    {name} ({version})\n\nPLATFORMS\n  ruby\n"
    elif ecosystem == "packagist":
        path = root / "composer.lock"
        value = json.dumps({"packages": [{"name": name, "version": version}]})
    elif ecosystem == "editor-extension":
        publisher, extension = name.split(".", 1)
        path = root / ".vscode/extensions/sample.extension-1.0.0/package.json"
        value = json.dumps({"publisher": publisher, "name": extension, "version": version})
    elif ecosystem == "go":
        path = root / "go.sum"
        value = f"{name} {version} h1:abc=\n"
    else:
        raise ValueError("Add a parser fixture for the new ecosystem")
    path.parent.mkdir(parents=True)
    path.write_text(value)


def check_batch(batch):
    with tempfile.TemporaryDirectory() as temp:
        project = Path(temp).resolve() / "code"
        expected = []
        for index, (entry, version) in enumerate(batch):
            fixture(project / str(index), entry["ecosystem"], entry["package"], version)
            if version in entry["versions"]:
                expected.append((entry["id"], version, entry["severity"]))
        result = subprocess.run(
            ["bumblebee", "scan", "--profile", "project", "--root", project, "--findings-only",
             "--exposure-catalog", CATALOG, "--max-duration", "30s"],
            env={"HOME": temp, "PATH": os.environ["PATH"]}, timeout=35, check=True, capture_output=True,
        )
        records = [json.loads(line) for line in result.stdout.splitlines()]
        summary = records.pop()
        assert summary["record_type"] == "scan_summary" and summary["status"] == "complete"
        assert summary["files_considered"] == len(batch)
        assert sorted((r["catalog_id"], r["version"], r["severity"]) for r in records) == sorted(expected)


if __name__ == "__main__":
    entries = json.loads(CATALOG.read_bytes())["entries"]
    assert entries and all(e["source"].startswith("https://") for e in entries)
    cases = [(e, v) for e in entries for v in e["versions"]]
    print(f"Checking {len(cases)} listed versions and {len(entries)} unlisted versions")
    cases.extend((e, "0.0.0-unlisted") for e in entries)
    assert len(cases) <= 16384
    for start in range(0, len(cases), 512):
        check_batch(cases[start:start + 512])

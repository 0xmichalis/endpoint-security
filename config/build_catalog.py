"""Rebuild the reviewed offline snapshot from Bumblebee's published catalogs."""
import json
import re
import subprocess
from pathlib import Path

REVISION = "d8c4986d6818dfd53b9a5c79842c6108ad15e745"
UPSTREAM = f"https://github.com/perplexityai/bumblebee/blob/{REVISION}/threat_intel"


def build(directory):
    entries = {}
    for path in sorted(directory.glob("*.json")):
        data = json.loads(path.read_bytes())
        if data["schema_version"] != "0.2.0" or not data["entries"]:
            raise ValueError(f"Unexpected catalog in {path.name}")
        for item in data["entries"]:
            entry = {k: item[k] for k in ("id", "ecosystem", "package", "versions", "severity", "source")}
            # The AntV export repeats the npm scope marker. OSV lists a single @.
            if path.name == "antv-mini-shai-hulud.json" and entry["package"].startswith("@@"):
                entry["package"] = entry["package"][1:]
            if entry["ecosystem"] == "npm" and not re.fullmatch(
                r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+", entry["package"]
            ):
                raise ValueError(f"Invalid npm name in {path.name}")
            if not entry["source"].startswith("https://"):
                entry["source"] = f"{UPSTREAM}/{path.name}"
            if entry["id"] in entries or not entry["versions"] or "*" in entry["versions"]:
                raise ValueError(f"Duplicate ID or missing exact versions in {path.name}")
            entries[entry["id"]] = entry
    if not entries:
        raise ValueError("No campaign catalogs found")
    # Keep one entry per line so version changes are reviewable in a diff.
    rows = ",\n".join("    " + json.dumps(entries[k]) for k in sorted(entries))
    return (
        '{\n  "schema_version": "0.2.0",\n'
        f'  "_source": "{UPSTREAM}/README.md",\n'
        '  "_comment": "Bumblebee campaign data, Apache-2.0. Merged exact versions and sources, '
        'corrected double npm scope markers in the AntV export. See catalog.LICENSE.",\n'
        '  "entries": [\n' + rows + '\n  ]\n}\n'
    )


if __name__ == "__main__":
    # Use the same Go module distribution as the scanner. No feed is fetched on endpoints.
    module = subprocess.run(
        ["go", "mod", "download", "-json", f"github.com/perplexityai/bumblebee@{REVISION}"],
        check=True, capture_output=True, timeout=120,
    )
    root = Path(json.loads(module.stdout)["Dir"])
    catalog = build(root / "threat_intel")
    destination = Path(__file__).parent
    if (root / "LICENSE").read_bytes() != (destination / "catalog.LICENSE").read_bytes():
        raise SystemExit("Review the upstream license before updating the catalog")
    (destination / "catalog.json").write_text(catalog, encoding="utf-8")

"""Rebuild the reviewed offline snapshot from Bumblebee's published catalogs."""
import itertools
import json
import re
import shutil
import subprocess
import urllib.parse
from pathlib import Path

REVISION = "d8c4986d6818dfd53b9a5c79842c6108ad15e745"
MODULE_SUM = "h1:nGKAIRoB9DcMg+Z2SKvU8LQjj/Q2HyEAC0fNWWmlFwI="
UPSTREAM = f"https://github.com/perplexityai/bumblebee/blob/{REVISION}/threat_intel"
MAX_BYTES = 4 * 1024 * 1024  # Also enforced by the endpoint.
MAX_CASES = 16384  # Includes an unlisted control for each package.


def source_url(value, path):
    if not value.startswith("https://"):
        return f"{UPSTREAM}/{path.name}"
    url = urllib.parse.urlsplit(value)
    if (not url.hostname or url.username is not None or url.query or url.fragment
            or any(c.isspace() for c in value) or not value.isprintable()):
        raise ValueError(f"Expected a public advisory link in {path.name}")
    return value


def build(directory):
    entries = {}
    paths = sorted(itertools.islice(directory.glob("*.json"), 65))
    if len(paths) > 64:
        raise ValueError("Review the expanded campaign set")
    cases = 0
    for path in paths:
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("Oversized source catalog")
        data = json.loads(raw)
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
            entry["source"] = source_url(entry["source"], path)
            versions = entry["versions"]
            if (entry["id"] in entries or not isinstance(versions, list) or not versions
                    or any(not isinstance(v, str) or not v or "*" in v for v in versions)
                    or len(set(versions)) != len(versions)):
                raise ValueError(f"Duplicate ID or missing exact versions in {path.name}")
            cases += 1 + len(versions)
            if cases > MAX_CASES:
                raise ValueError("Catalog exceeds the verification budget")
            entries[entry["id"]] = entry
    if not entries:
        raise ValueError("No campaign catalogs found")
    # Keep one entry per line so version changes are reviewable in a diff.
    rows = ",\n".join("    " + json.dumps(entries[k]) for k in sorted(entries))
    catalog = (
        '{\n  "schema_version": "0.2.0",\n'
        f'  "_source": "{UPSTREAM}/README.md",\n'
        '  "_comment": "Bumblebee campaign data, Apache-2.0. Merged exact versions and sources, '
        'corrected double npm scope markers in the AntV export. See catalog.LICENSE.",\n'
        '  "entries": [\n' + rows + '\n  ]\n}\n'
    )
    if len(catalog.encode()) > MAX_BYTES:
        raise ValueError("Exposure catalog exceeds the client size limit")
    return catalog


if __name__ == "__main__":
    # Use the same Go module distribution as the scanner. No feed is fetched on endpoints.
    go = shutil.which("go")
    if not go:
        raise SystemExit("Install Go to rebuild the catalog")
    module = subprocess.run(  # noqa: S603 - fixed module and reviewed revision, no shell
        [go, "mod", "download", "-json", f"github.com/perplexityai/bumblebee@{REVISION}"],
        check=True, capture_output=True, timeout=120,
    )
    metadata = json.loads(module.stdout)
    if metadata["Sum"] != MODULE_SUM:
        raise SystemExit("Unexpected upstream module checksum")
    root = Path(metadata["Dir"])
    catalog = build(root / "threat_intel")
    destination = Path(__file__).parent
    if (root / "LICENSE").read_bytes() != (destination / "catalog.LICENSE").read_bytes():
        raise SystemExit("Review the upstream license before updating the catalog")
    (destination / "catalog.json").write_text(catalog, encoding="utf-8")

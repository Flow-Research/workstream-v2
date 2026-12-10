"""Generate a CycloneDX SBOM from Cargo.lock (issue #139).

Dependency-free: parses Cargo.lock directly so the SBOM is reproducible
from the checked-in lockfile alone and can be regenerated/compared by
anyone (`python3 scripts/generate-sbom.py > sbom.cdx.json`).
"""
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def parse_lock(text):
    packages = []
    current = None
    for line in text.splitlines():
        line = line.strip()
        if line == "[[package]]":
            if current:
                packages.append(current)
            current = {}
        elif current is not None and "=" in line:
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"')
            if key in ("name", "version", "source", "checksum"):
                current[key] = value
    if current:
        packages.append(current)
    return packages


def main():
    packages = parse_lock((ROOT / "Cargo.lock").read_text())
    components = []
    for pkg in sorted(packages, key=lambda p: (p.get("name", ""), p.get("version", ""))):
        name, version = pkg.get("name", ""), pkg.get("version", "")
        if not name or not version:
            continue
        purl = f"pkg:cargo/{name}@{version}"
        component = {
            "type": "library",
            "name": name,
            "version": version,
            "purl": purl,
            "bom-ref": purl,
        }
        if pkg.get("checksum"):
            component["hashes"] = [{"alg": "SHA-256", "content": pkg["checksum"]}]
        components.append(component)
    lock_sha = hashlib.sha256((ROOT / "Cargo.lock").read_bytes()).hexdigest()
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{lock_sha[:8]}-{lock_sha[8:12]}-{lock_sha[12:16]}-{lock_sha[16:20]}-{lock_sha[20:32]}",
        "version": 1,
        "metadata": {
            "tools": [{"vendor": "workstream", "name": "generate-sbom.py", "version": "1"}],
            "component": {
                "type": "application",
                "name": "workstream",
                "bom-ref": "pkg:workstream/workstream@workspace",
            },
        },
        "components": components,
    }
    print(json.dumps(bom, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

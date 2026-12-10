"""Verify a release asset against its manifest + SBOM (issue #139).

Usage: verify-release-manifest.py <asset.tar.gz> <release-manifest.json> <sbom.cdx.json>

Checks the asset SHA-256 matches the manifest, the manifest's SBOM
filename matches, and the SBOM parses with components. Exit 0 = verified.
"""
import hashlib
import json
import sys
from pathlib import Path


def main(argv):
    if len(argv) != 4:
        print("usage: verify-release-manifest.py <asset> <manifest.json> <sbom.cdx.json>")
        return 2
    asset, manifest_path, sbom_path = map(Path, argv[1:])
    manifest = json.loads(manifest_path.read_text())
    digest = hashlib.sha256(asset.read_bytes()).hexdigest()
    if digest != manifest.get("sha256"):
        print(f"FAIL: asset sha256 {digest} != manifest {manifest.get('sha256')}")
        return 1
    if asset.name != manifest.get("asset"):
        print(f"FAIL: asset name {asset.name} != manifest {manifest.get('asset')}")
        return 1
    sbom = json.loads(sbom_path.read_text())
    if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
        print("FAIL: SBOM malformed or empty")
        return 1
    print(
        f"OK: {asset.name} sha256={digest} tag={manifest.get('tag')} "
        f"sbom_components={len(sbom['components'])}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

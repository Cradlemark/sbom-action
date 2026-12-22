"""Check the files the action produced in an end-to-end CI run.

python3 tests/e2e_check.py --dir sbom --version 0.1.0 --component zephyr --images 2
"""

import argparse
import glob
import json
import os
import sys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--component", action="append", default=[])
    parser.add_argument("--images", type=int, default=0)
    parser.add_argument("--expect", action="append", default=[], metavar="NAME=VERSION",
                        help="a component that must have this version")
    args = parser.parse_args()

    spdx_files = glob.glob(os.path.join(args.dir, "*.spdx.json"))
    cdx_files = glob.glob(os.path.join(args.dir, "*.cdx.json"))
    assert len(spdx_files) == 1, f"expected one SPDX file, found {spdx_files}"
    assert len(cdx_files) == 1, f"expected one CycloneDX file, found {cdx_files}"
    spdx = json.load(open(spdx_files[0]))
    cdx = json.load(open(cdx_files[0]))

    assert cdx["metadata"]["component"]["version"] == args.version, cdx["metadata"]["component"]
    names = {c["name"] for c in cdx.get("components", [])}
    spdx_names = {p["name"] for p in spdx.get("packages", [])}
    for wanted in args.component:
        assert wanted in names, f"{wanted} missing from CycloneDX components {sorted(names)}"
        assert wanted in spdx_names, f"{wanted} missing from SPDX packages {sorted(spdx_names)}"
    versions = {c["name"]: c.get("version", "") for c in cdx.get("components", [])}
    for expected in args.expect:
        name, _, version = expected.partition("=")
        assert versions.get(name) == version, f"{name}: expected version {version}, found {versions.get(name)!r}"
    if args.images:
        firmware = [c for c in cdx["components"] if c.get("type") == "firmware"]
        assert len(firmware) == args.images, f"expected {args.images} images, found {[c['name'] for c in firmware]}"
    reports = glob.glob(os.path.join(args.dir, "*.vulnerabilities.json"))
    assert reports, "no vulnerability report"
    report = json.load(open(reports[0]))
    assert report.get("descriptor", {}).get("name") == "grype"
    print(f"ok: {len(names)} components, {len(report.get('matches') or [])} vulnerability matches")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Stand-in for the grype binary in tests: writes a recorded report."""
import os
import shutil
import sys

args = sys.argv[1:]
if args[:1] == ["version"]:
    print("Application: grype\nVersion: 0.124.0 (test double)")
    sys.exit(0)
if not args or not args[0].startswith("sbom:") or not os.path.isfile(args[0][5:]):
    print("fake grype: expected sbom:<existing file>", file=sys.stderr)
    sys.exit(1)
if os.environ.get("FAKE_GRYPE_FAIL"):
    print("failed to load vulnerability db", file=sys.stderr)
    sys.exit(1)
shutil.copyfile(os.environ["FAKE_GRYPE_REPORT"], args[args.index("--file") + 1])

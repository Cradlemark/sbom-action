"""Run one step of the Cradlemark SBOM action: python3 entrypoint.py {run,release,upload,gate,check}."""

import sys

from cradlemark.cli import main

if __name__ == "__main__":
    sys.exit(main())

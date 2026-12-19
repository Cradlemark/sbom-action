# Changelog

## 0.1.0

First version.

- ESP-IDF: SBOM with Espressif's esp-idf-sbom, also for builds made inside the
  ESP-IDF Docker image (esp-idf-ci-action).
- Zephyr: product SBOM from `west spdx` for every sysbuild image, without
  `west spdx --init` before the build. Identifiers added for Zephyr 3.7 kernels.
- SPDX and CycloneDX output, firmware hashes, job summary.
- Vulnerability check with Grype, with Espressif's "not affected" statements applied.
- Release assets (private repositories by default) and workflow artifact.

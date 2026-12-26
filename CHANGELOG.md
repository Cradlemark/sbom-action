# Changelog

## 1.3.0

- Cradlemark app: each vulnerability is sent with its public description, so you
  can judge it without leaving the app. Nothing changes if you don't use the app.

## 1.2.0

- Optional: `cradlemark-product` records each release in the Cradlemark app, and
  the new `cradlemark/sbom-action/check` action checks the recorded releases
  against current vulnerability data. Without the input, nothing is sent, as
  before.

## 1.1.0

- nRF Connect SDK: tested with v3.4.3 (nrf52840dk, MCUboot, sysbuild), now
  also in CI. The SDK component (`nrf`) gets its release version from the
  SDK's `VERSION` file when `west spdx` gives only a commit.
- SPDX: licence references outside the SPDX list, such as
  `LicenseRef-Nordic-5-Clause`, are declared in `hasExtractedLicensingInfos`.
  Without this, SBOMs of nRF Connect SDK builds failed SPDX validation.
- Zephyr: commits that `west spdx` marks with `-off` (a workspace whose git
  remotes don't match the manifest, such as some partial clones) are no longer
  taken for versions. Before, the Zephyr CPE could be built from the commit.
- README: the vulnerability check section now says what Grype can't match
  yet: CVEs that NVD hasn't analysed, which in 2026 are most new ones,
  including most of the Zephyr Project's own and every MCUboot CVE.

## 1.0.0

First version.

- ESP-IDF: SBOM with Espressif's esp-idf-sbom, also for builds made inside the
  ESP-IDF Docker image (esp-idf-ci-action).
- Zephyr: product SBOM from `west spdx` for every sysbuild image, without
  `west spdx --init` before the build. Identifiers added for Zephyr 3.7 kernels.
- SPDX and CycloneDX output, firmware hashes, job summary.
- Vulnerability check with Grype, with Espressif's "not affected" statements applied.
- Release assets (private repositories by default) and workflow artifact.

# Cradlemark SBOM action

Creates a software bill of materials (SBOM) for every firmware build, from your
ESP-IDF or Zephyr build data, and checks it for known vulnerabilities.

The EU Cyber Resilience Act asks manufacturers to keep an SBOM for each product
release (Annex I, Part II (1)). This action produces one in SPDX and CycloneDX
from the same build that produces your firmware, so the two always match.

```yaml
- uses: cradlemark/sbom-action@v1
  with:
    build-dir: firmware/build
```

Add it after your build step, in the same job. It finds out on its own whether
the build directory is ESP-IDF or Zephyr.

## What you get

- **`<product>-<version>.spdx.json`**: SPDX 2.3 (Zephyr) or 2.2 (ESP-IDF).
- **`<product>-<version>.cdx.json`**: CycloneDX 1.6.
- **`<product>-<version>.vulnerabilities.json`**: the Grype report for this build.
- **`raw/`** (Zephyr): the SPDX documents `west spdx` wrote for each image, with
  file-level detail and hashes.
- **A job summary**: components, firmware hashes, vulnerabilities found and
  anything to fix.
- **Release assets**: on a release, the SPDX and CycloneDX files are attached to
  it. In public repositories this needs `attach-to-release: true`, because
  release assets are public.

The files are also uploaded as a workflow artifact. Workflow artifacts expire
(90 days by default), so don't rely on them as your long-term record.

## What it handles for you

The toolchains already contain SBOM generators. Using them in CI has a few
traps; the action deals with them.

**ESP-IDF** (uses Espressif's [esp-idf-sbom](https://github.com/espressif/esp-idf-sbom))

- If you build with `espressif/esp-idf-ci-action` or `docker run`, the paths in
  `project_description.json` exist only inside the container, so running
  esp-idf-sbom afterwards fails. The action spots this and runs the tool in the
  same ESP-IDF image, with your repository mounted where the build saw it.
- It keeps only components that are linked into the firmware
  (`--rem-config --rem-unused`). Set `components: all` to keep everything.
- If `PROJECT_VER` is still the default `"1"`, or differs from the release tag,
  the summary says so. On a release with the default `"1"`, the SBOM uses the tag.
- Espressif's own CVE assessments, shipped inside the SBOM, are applied to the
  vulnerability check, so CVEs Espressif marked "not affected" aren't reported
  as open.

**Zephyr** (uses `west spdx`)

- `west spdx` normally needs `west spdx --init` *before* the build. If you
  didn't run it, the action re-runs CMake's configure step to get the data it
  needs. Nothing is rebuilt.
- With sysbuild, `west spdx -d build` fails with a misleading message. The action
  reads `domains.yaml` and covers every image (application, MCUboot, network
  core), then merges them into one product SBOM.
- If `CONFIG_BUILD_OUTPUT_META` is missing, the error names the image and the
  exact file to change.
- Zephyr 3.7 and earlier record the kernel only by git commit, with no version,
  CPE or supplier, so vulnerability databases can't match it. The action adds
  these from the build's own version file and marks them as added.
- Every module in the west workspace appears in Zephyr's documents, used or not.
  The product SBOM keeps only modules that contributed code, and lists the rest
  in the summary.
- nRF Connect SDK: the SDK itself (`nrf`) is recorded with its release version
  from its `VERSION` file, not only a commit. Zephyr, MCUboot and the other
  modules are Nordic's forks; their purls point at those forks and the commit
  the build used. Nordic's own licence (`LicenseRef-Nordic-5-Clause`) is
  declared in the SPDX document, as SPDX requires.

## Setup

### ESP-IDF

Build first, then run the action on the build directory. See
[`examples/esp-idf.yml`](examples/esp-idf.yml) for a full release workflow.

```yaml
- uses: espressif/esp-idf-ci-action@v1
  with:
    esp_idf_version: v5.4
    target: esp32c3
    path: firmware
- uses: cradlemark/sbom-action@v1
  with:
    build-dir: firmware/build
```

Set `PROJECT_VER` (or add a `version.txt` next to your top-level
`CMakeLists.txt`) so each SBOM names the version you ship.

### Zephyr and nRF Connect SDK

Enable `CONFIG_BUILD_OUTPUT_META=y` in `prj.conf`. With sysbuild, add the same
line to `sysbuild/<image>.conf` for each extra image, for example
`sysbuild/mcuboot.conf`. Run the action in the same job and container as
`west build`. See [`examples/zephyr.yml`](examples/zephyr.yml).

```yaml
- run: west build -b nrf52840dk/nrf52840 app -d build
- uses: cradlemark/sbom-action@v1
  with:
    build-dir: build
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `build-dir` | `build` | Build directory, relative to the repository root. For sysbuild, the top-level build directory. |
| `toolchain` | `auto` | `auto`, `esp-idf` or `zephyr`. |
| `product-name` | project or repository name | Product name in the SBOM. |
| `product-version` | release tag, `PROJECT_VER` or `git describe` | Firmware version in the SBOM. A leading `v` is dropped from tags. |
| `supplier` | repository owner | Manufacturer named in the SBOM. |
| `components` | `linked` | `linked`: only components that contribute code. `all`: everything the build saw. |
| `format` | `both` | `both`, `spdx` or `cyclonedx`. |
| `output-dir` | `sbom` | Where the files go. |
| `scan` | `true` | Check for known vulnerabilities with Grype. |
| `fail-on` | empty | Fail the job at or above `low`, `medium`, `high` or `critical`. The files are saved first. |
| `attach-to-release` | `auto` | `auto`: attach in private repositories. `true`: always. `false`: never. |
| `upload-artifact` | `true` | Upload the files as a workflow artifact. |
| `artifact-name` | `sbom-<product>-<version>` | Set this when the action runs more than once in a workflow. |
| `cradlemark-product` | empty | Product id from the Cradlemark app. Empty sends nothing. See [Cradlemark app](#cradlemark-app-optional). |
| `github-token` | `github.token` | Needs `contents: write` to attach release assets. |
| `esp-idf-image` | detected | The ESP-IDF image the build ran in, if the action can't tell (for example a custom image). |
| `esp-idf-sbom-version` | `1.5.0` | Version of Espressif's tool. |
| `grype-version` | `0.124.0` | Version of Grype. |

## Outputs

`spdx-file`, `cyclonedx-file`, `vulnerability-report`, `output-dir`,
`toolchain`, `product-version`, `component-count`, `vulnerability-count`,
`critical-count`, `high-count`, `release-assets` and `cradlemark-release`.

If your release is created later in the job, pass the files to it:

```yaml
- id: sbom
  uses: cradlemark/sbom-action@v1
- uses: softprops/action-gh-release@76df9a0d4636bcedaa4271df5a97749b18adabf5 # v3.0.6
  with:
    files: |
      ${{ steps.sbom.outputs.spdx-file }}
      ${{ steps.sbom.outputs.cyclonedx-file }}
```

## About the vulnerability check

The check runs [Grype](https://github.com/anchore/grype) on the SBOM. Grype
matches the CPEs and package URLs in it against public databases, including the
NVD and GitHub advisories. Keep in mind:

- It is a check of this build on this day. New vulnerabilities are published
  daily, so a release that is clean today may not be next month.
- Matching depends on identifiers. A component without a CPE, such as a module
  pinned only to a git commit, can't be matched reliably. The summary lists these.
- Matching also depends on NVD. NVD hasn't yet analysed most CVEs published
  in 2026, including most of those the Zephyr Project reports for itself and
  every MCUboot CVE, so they have no CPE for Grype to match. A clean result
  isn't a guarantee: follow your components' own security advisories too.
- A match is a lead, not a verdict. Whether a vulnerability affects your product
  depends on how you use the component.

The vulnerability report is kept in the workflow artifact and is never attached
to releases.

## Cradlemark app (optional)

The [Cradlemark app](https://app.cradlemark.com), in early access, keeps a
record of each release: its SBOM, daily vulnerability checks, your decisions and
your CRA reports. The action works fully without it.

To record releases, set the product id from the app's Connect page and let the
job identify itself. GitHub proves which repository is calling, so there is no
secret to store.

```yaml
permissions:
  contents: write
  id-token: write

steps:
  # after your build step
  - uses: cradlemark/sbom-action@v1
    with:
      build-dir: build
      cradlemark-product: prd_...
```

Only runs for a release or tag are sent. For the daily check, add the workflow in
[`examples/daily-check.yml`](examples/daily-check.yml): it downloads the SBOM of
each monitored release from the app, runs Grype in your workflow and sends back
the result.

## Data

The action runs entirely in your workflow. It sends nothing to Cradlemark unless
you set `cradlemark-product`. Then it sends, for releases and tags: the SPDX and
CycloneDX files, the component list, the vulnerabilities found, the version, tag
and toolchain, and GitHub's token naming the repository, commit and run. Never
your source code or firmware.

It downloads esp-idf-sbom from PyPI (ESP-IDF only), Grype from its GitHub releases
(checked against the published checksums), and Grype's vulnerability database.
Without `cradlemark-product`, your SBOM is only ever uploaded to your own
repository.

## Supported

- Linux runners, x86-64 and arm64. macOS runners should work, except for the
  Docker-based ESP-IDF path, but are untested.
- ESP-IDF release branches that esp-idf-sbom supports.
- Zephyr: tested with 3.7 LTS and main, with and without sysbuild.
- nRF Connect SDK: tested with v3.4.3 (Zephyr 4.4.2) in Nordic's toolchain
  image, nrf52840dk with MCUboot under sysbuild.
- Python 3.8 or newer in the job (it is in the ESP-IDF and Zephyr images). The
  action uses only the Python standard library.

Not yet: Yocto, and toolchains outside ESP-IDF and Zephyr.

## Not legal advice

This action produces evidence that the CRA asks for. It doesn't make a product
compliant, and it isn't legal advice.

## License

Apache-2.0

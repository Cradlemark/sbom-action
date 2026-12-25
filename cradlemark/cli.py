"""Entry point for the action's steps: run, release, upload, gate; and the daily check."""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import sys
import traceback
import uuid
from typing import Dict, List, Optional

from . import __version__, espidf, model, release, scan, summary, util, zephyr
from .spdx import load_cyclonedx_file

TOOLCHAIN_LABELS = {"zephyr": "Zephyr", "esp-idf": "ESP-IDF"}


# --------------------------------------------------------------------------
# Context
# --------------------------------------------------------------------------

def workspace() -> str:
    return os.environ.get("GITHUB_WORKSPACE") or os.getcwd()


def resolve(path: str) -> str:
    if os.path.isabs(path):
        return os.path.normpath(path)
    return os.path.normpath(os.path.join(workspace(), path))


_STATE_PATH = ""


def state_path() -> str:
    """Where the run step leaves its results for the release and gate steps.

    The run step picks a unique name (the action may run several times in one
    job) and passes it on as the "state" step output.
    """
    global _STATE_PATH
    explicit = os.environ.get("CRADLEMARK_STATE")
    if explicit:
        return explicit
    if not _STATE_PATH:
        temp = os.environ.get("RUNNER_TEMP") or "/tmp"
        _STATE_PATH = os.path.join(temp, f"cradlemark-state-{uuid.uuid4().hex[:12]}.json")
    return _STATE_PATH


def save_state(state: dict) -> None:
    with open(state_path(), "w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2)


def load_state() -> dict:
    path = state_path()
    if not os.path.isfile(path):
        raise util.ActionError("The SBOM step did not run, so there is nothing to do here.")
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def strip_v(version: str) -> str:
    """'v2.4.1' -> '2.4.1'; other strings unchanged."""
    if version[:1] in ("v", "V") and version[1:2].isdigit():
        return version[1:]
    return version


def default_version(tag: str) -> str:
    if tag:
        return strip_v(tag)
    result = util.run(
        ["git", "-C", workspace(), "describe", "--tags", "--always", "--dirty"], check=False, capture=True
    ) if shutil.which("git") else None
    if result is not None and result.returncode == 0 and result.stdout.strip():
        return result.stdout.strip()
    sha = os.environ.get("GITHUB_SHA", "")
    return sha[:12] if sha else "unversioned"


def detect_toolchain(build_dir: str, requested: str) -> str:
    requested = (requested or "auto").lower()
    if requested not in ("auto", "zephyr", "esp-idf"):
        raise util.ActionError(f'toolchain must be auto, zephyr or esp-idf (got "{requested}").')
    if not os.path.isdir(build_dir):
        raise util.ActionError(
            f"Build directory not found: {build_dir}",
            hint="Run this action after your build step, in the same job, and set build-dir to the build directory.",
        )
    if requested != "auto":
        return requested
    if espidf.is_espidf_build(build_dir):
        return "esp-idf"
    if zephyr.is_zephyr_build(build_dir):
        return "zephyr"
    raise util.ActionError(
        f"{build_dir} does not look like an ESP-IDF or Zephyr build directory.",
        hint="ESP-IDF builds have project_description.json; Zephyr builds have zephyr/.config or domains.yaml.",
    )


OUTPUT_SUFFIXES = (".spdx.json", ".cdx.json", ".vulnerabilities.json")


def prepare_output_dir(output_dir: str, build_dir: str) -> None:
    """Create the output directory and clear what an earlier run of the action left there.

    Only the action's own files are removed, never anything else.
    """
    real = os.path.realpath(output_dir)
    if real in (os.path.realpath(workspace()), os.path.realpath(os.sep)) or os.path.realpath(build_dir).startswith(
        real + os.sep
    ):
        raise util.ActionError(
            f"output-dir ({output_dir}) must be a directory of its own, such as sbom.",
        )
    os.makedirs(output_dir, exist_ok=True)
    for name in os.listdir(output_dir):
        path = os.path.join(output_dir, name)
        if name == "raw" and os.path.isdir(path):
            shutil.rmtree(path)
        elif name.endswith(OUTPUT_SUFFIXES) and os.path.isfile(path):
            os.remove(path)


# --------------------------------------------------------------------------
# run: generate the SBOM, check it, write the summary and outputs
# --------------------------------------------------------------------------

def command_run() -> None:
    build_dir = resolve(util.get_input("build-dir", "build"))
    toolchain = detect_toolchain(build_dir, util.get_input("toolchain", "auto"))
    include_unused = util.get_input("components", "linked").lower() == "all"
    if util.get_input("components", "linked").lower() not in ("linked", "all"):
        raise util.ActionError('components must be "linked" or "all".')
    formats = util.get_input("format", "both").lower()
    if formats not in ("both", "spdx", "cyclonedx"):
        raise util.ActionError('format must be both, spdx or cyclonedx.')
    output_dir = resolve(util.get_input("output-dir", "sbom"))
    event = release.load_event()
    tag = release.release_tag(event)

    repository = os.environ.get("GITHUB_REPOSITORY", "")
    supplier = util.get_input("supplier", os.environ.get("GITHUB_REPOSITORY_OWNER", ""))
    product = model.Product(
        name=util.get_input("product-name", ""),
        version=util.get_input("product-version", ""),
        supplier=supplier,
        toolchain=TOOLCHAIN_LABELS[toolchain],
    )
    notes: List[str] = []

    prepare_output_dir(output_dir, build_dir)
    raw_dir = os.path.join(output_dir, "raw")
    util.info(f"Cradlemark SBOM action {__version__}: {TOOLCHAIN_LABELS[toolchain]} build in {build_dir}")

    if toolchain == "zephyr":
        cache = util.parse_cmake_cache(os.path.join(build_dir, "CMakeCache.txt"))
        if not product.name:
            product.name = repository.split("/")[-1] if repository else (cache.get("CMAKE_PROJECT_NAME") or "firmware")
        if not product.version:
            product.version = default_version(tag)
        os.makedirs(raw_dir)
        zephyr.generate(build_dir, product, raw_dir, include_unused)
        slug = util.slugify(f"{product.name}-{product.version}")
        spdx_path = os.path.join(output_dir, f"{slug}.spdx.json")
        cdx_path = os.path.join(output_dir, f"{slug}.cdx.json")
        timestamp = model.utc_now()
        if formats in ("both", "spdx"):
            model.write_json(model.to_spdx(product, timestamp), spdx_path)
        if formats in ("both", "cyclonedx"):
            model.write_json(model.to_cyclonedx(product, timestamp), cdx_path)
        native_cdx = ""
        unmatched = [
            c.name for c in product.components.values()
            if c.kind == "library" and not c.cpes
        ]
        if unmatched:
            notes.append(
                "No CPE for " + ", ".join(unmatched) + ", so vulnerability databases cannot match "
                + ("it" if len(unmatched) == 1 else "them")
                + " reliably. Add security: external-references to the module's zephyr/module.yml, "
                "or ask the module's maintainer to."
            )
        enriched = [c.name for c in product.components.values() if c.enriched]
        if enriched:
            notes.append(
                "The Zephyr SPDX documents lacked identifiers for "
                + ", ".join(enriched)
                + "; the action added them from the build data and marked them in the SBOM. Newer Zephyr "
                "versions record them itself."
            )
    else:
        description = espidf.load_description(build_dir)
        if not product.name:
            product.name = str(description.get("project_name") or "firmware")
        recorded_version = str(description.get("project_version") or "")
        explicit_version = product.version
        version_source = ""
        if explicit_version:
            version_source = "the product-version input" if explicit_version != recorded_version else ""
        elif recorded_version and recorded_version != "1":
            product.version = recorded_version
        elif tag:
            product.version = strip_v(tag)
            version_source = f"the release tag {tag}"
        else:
            product.version = recorded_version or default_version("")
        temp = os.environ.get("RUNNER_TEMP") or "/tmp"
        tool_dir = os.path.join(temp, "cradlemark-esp-idf-sbom")
        native_dir = os.path.join(temp, "cradlemark-esp-idf-out")
        if os.path.isdir(native_dir):
            shutil.rmtree(native_dir)
        os.makedirs(native_dir)
        product, native_spdx, native_cdx = espidf.generate(
            build_dir,
            product,
            native_dir,
            util.get_input("esp-idf-sbom-version", "1.5.0"),
            tool_dir,
            include_unused,
            util.get_input("esp-idf-image", ""),
            workspace(),
        )
        slug = util.slugify(f"{product.name}-{product.version}")
        spdx_path = os.path.join(output_dir, f"{slug}.spdx.json")
        cdx_path = os.path.join(output_dir, f"{slug}.cdx.json")
        if version_source:
            espidf.set_product_version(native_spdx, native_cdx, product.version)
            notes.append(
                f'The SBOM names the firmware version {product.version}, taken from {version_source}; the build '
                f'recorded "{recorded_version}" (PROJECT_VER). Set PROJECT_VER, or add a version.txt, so both agree.'
            )
        elif tag and recorded_version and strip_v(recorded_version) != strip_v(tag):
            notes.append(
                f'The SBOM names the firmware version "{recorded_version}" (PROJECT_VER), but this run is for '
                f'{tag}. Set PROJECT_VER, or add a version.txt, so the SBOM names the version you ship.'
            )
        elif product.version == "1":
            notes.append(
                'The firmware version is "1", the ESP-IDF default. Set PROJECT_VER so each SBOM names its release.'
            )
        if formats in ("both", "spdx"):
            shutil.copyfile(native_spdx, spdx_path)
        if formats in ("both", "cyclonedx"):
            shutil.copyfile(native_cdx, cdx_path)

    if product.excluded:
        util.info("Unused modules left out: " + ", ".join(product.excluded))

    state = {
        "toolchain": toolchain,
        "toolchain_label": TOOLCHAIN_LABELS[toolchain],
        "slug": slug,
        "output_dir": output_dir,
        "build_dir": build_dir,
        "tag": tag,
        "notes": notes,
        "files": {
            "spdx": spdx_path if os.path.isfile(spdx_path) else "",
            "cdx": cdx_path if os.path.isfile(cdx_path) else "",
            "spdx_name": os.path.basename(spdx_path) if os.path.isfile(spdx_path) else "",
            "cdx_name": os.path.basename(cdx_path) if os.path.isfile(cdx_path) else "",
            "native_cdx": native_cdx if toolchain == "esp-idf" else "",
        },
        "product": product_state(product),
    }

    if util.get_bool_input("scan", True):
        state["scan"] = run_scan(state, product)
    else:
        state["scan"] = {"skipped": True}

    save_state(state)
    util.append_summary(summary.render(state))
    for note in notes:
        util.warning(note)
    write_outputs(state)


def product_state(product: model.Product) -> dict:
    # The rows only say which kinds of identifier a component has.
    exact = {(c.name, c.version): [*c.cpes, *c.purls] for c in product.components.values()}
    return {
        "name": product.name,
        "version": product.version,
        "supplier": product.supplier,
        "toolchain_version": product.toolchain_version,
        "images": [dataclasses.asdict(image) for image in product.images],
        "files": [dataclasses.asdict(f) for f in product.files],
        "excluded": product.excluded,
        "components": [
            {
                "name": name,
                "version": version,
                "supplier": supplier,
                "identifiers": identifiers,
                "cpes_and_purls": exact.get((name, version), []),
                "enriched": next((c.enriched for c in product.components.values() if c.name == name), []),
            }
            for name, version, supplier, identifiers in model.component_rows(product)
        ],
    }


def run_scan(state: dict, product: model.Product) -> dict:
    files = state["files"]
    target = files.get("native_cdx") or files.get("cdx") or files.get("spdx")
    report_path = os.path.join(state["output_dir"], f"{state['slug']}.vulnerabilities.json")
    result: Dict[str, object] = {"ran": False}
    fail_on = util.get_input("fail-on", "")
    scan.threshold_index(fail_on)  # validate early
    try:
        with util.group("Vulnerability check (Grype)"):
            cache_root = os.environ.get("RUNNER_TOOL_CACHE") or os.environ.get("RUNNER_TEMP") or "/tmp"
            grype = os.environ.get("CRADLEMARK_GRYPE") or scan.install_grype(
                util.get_input("grype-version", "0.124.0"), cache_root
            )
            scan.run_grype(grype, target, report_path)
    except (util.ActionError, OSError) as exc:
        # Keep going: the SBOM is still useful and gets saved. With fail-on set,
        # the gate step fails the job after the files are uploaded.
        message = exc.message if isinstance(exc, util.ActionError) else str(exc)
        util.warning(f"The vulnerability check could not run, so this build was not checked: {message}")
        return {"ran": False, "error": message.splitlines()[0][:300]}

    with open(report_path, "r", encoding="utf-8") as handle:
        report = json.load(handle)
    findings = scan.parse_report(report)
    marked = 0
    if files.get("native_cdx") and os.path.isfile(files["native_cdx"]):
        doc = load_cyclonedx_file(files["native_cdx"])
        refs = {c.bom_ref: {"name": c.name, "purl": c.purl} for c in doc.components}
        if doc.root is not None:
            refs[doc.root.bom_ref] = {"name": doc.root.name, "purl": doc.root.purl}
        marked = scan.apply_statements(findings, doc.statements, refs)
    descriptor = report.get("descriptor") or {}
    db_status = ((descriptor.get("db") or {}).get("status")) or {}
    result.update(
        {
            "ran": True,
            "findings": [dataclasses.asdict(f) for f in findings],
            "counts": scan.counts(findings),
            "supplier_statements_applied": marked,
            "grype_version": descriptor.get("version", ""),
            "db_built": db_status.get("built", ""),
            "fail_on": fail_on,
        }
    )
    files["report"] = report_path
    files["report_name"] = os.path.basename(report_path)
    open_count = sum(1 for f in findings if not f.suppressed_by)
    util.info(f"{open_count} vulnerabilities matched ({marked} more marked not affected by the supplier)")
    return result


def write_outputs(state: dict) -> None:
    files = state["files"]
    scan_state = state.get("scan") or {}
    counts = scan_state.get("counts") or {}
    util.set_output("toolchain", state["toolchain"])
    util.set_output("product-name", state["product"]["name"])
    util.set_output("product-version", state["product"]["version"])
    util.set_output("spdx-file", files.get("spdx", ""))
    util.set_output("cyclonedx-file", files.get("cdx", ""))
    util.set_output("vulnerability-report", files.get("report", ""))
    util.set_output("output-dir", state["output_dir"])
    util.set_output("component-count", str(len(state["product"]["components"])))
    util.set_output("vulnerability-count", str(sum(counts.values())) if scan_state.get("ran") else "")
    util.set_output("critical-count", str(counts.get("critical", 0)) if scan_state.get("ran") else "")
    util.set_output("high-count", str(counts.get("high", 0)) if scan_state.get("ran") else "")
    util.set_output("artifact-name", util.get_input("artifact-name", f"sbom-{state['slug']}"))
    util.set_output("state", state_path())


# --------------------------------------------------------------------------
# release and gate
# --------------------------------------------------------------------------

def command_release() -> None:
    state = load_state()
    files = [p for p in (state["files"].get("spdx"), state["files"].get("cdx")) if p and os.path.isfile(p)]
    uploaded = release.attach(files, util.get_input("attach-to-release", "auto"), util.get_input("github-token", ""))
    util.set_output("release-assets", ",".join(uploaded))


def command_gate() -> None:
    state = load_state()
    fail_on = util.get_input("fail-on", "")
    if not fail_on:
        return
    scan_state = state.get("scan") or {}
    if scan_state.get("skipped"):
        raise util.ActionError("fail-on is set, but scan is turned off.")
    if not scan_state.get("ran"):
        raise util.ActionError("fail-on is set, but the vulnerability check did not run.")
    findings = [scan.Finding(**f) for f in scan_state.get("findings") or []]
    blocking = scan.blocking(findings, fail_on)
    if blocking:
        listed = ", ".join(f"{f.vuln_id} ({f.severity}, {f.package} {f.version})" for f in blocking[:10])
        more = f" and {len(blocking) - 10} more" if len(blocking) > 10 else ""
        raise util.ActionError(
            f"{len(blocking)} vulnerabilities at or above {fail_on}: {listed}{more}.",
            hint="The SBOM and the report were still saved. See the job summary for details.",
        )
    util.info(f"No vulnerabilities at or above {fail_on}.")


def command_upload() -> None:
    from . import app

    app.command_upload()


def command_check() -> None:
    from . import app

    app.command_check()


COMMANDS = {
    "run": command_run,
    "release": command_release,
    "upload": command_upload,
    "gate": command_gate,
    "check": command_check,
}


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in COMMANDS:
        print(f"usage: entrypoint.py {{{','.join(COMMANDS)}}}", file=sys.stderr)
        return 2
    try:
        COMMANDS[argv[0]]()
    except util.ActionError as exc:
        util.error(exc.message + (f"\n{exc.hint}" if exc.hint else ""))
        return 1
    except Exception:  # noqa: BLE001 - report unexpected failures clearly
        util.error("Unexpected error in the Cradlemark SBOM action. Please report it with this log.")
        traceback.print_exc()
        return 1
    return 0

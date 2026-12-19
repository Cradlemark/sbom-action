"""ESP-IDF: run Espressif's esp-idf-sbom on the build, wherever the build ran.

Traps this module handles so the user doesn't have to:

* esp-idf-sbom reads ``project_description.json`` and follows the absolute paths
  in it. When the firmware was built inside the ESP-IDF Docker image (for example
  with espressif/esp-idf-ci-action), those paths only exist inside the container
  (/opt/esp/idf, /app/<owner>/<repo>), so running the tool on the runner fails.
  The action detects this and runs the tool in the same image, with the
  repository mounted at the same path the build used.
* The tool is installed in its own virtual environment at a pinned version, so
  it does not disturb the ESP-IDF Python environment and results are repeatable.
* By default the SBOM keeps the components that are linked into the firmware
  (``--rem-config --rem-unused``), not every component the build system saw.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from typing import Dict, List, Tuple

from . import util
from .model import Component, Image, ImageFile, Product
from .spdx import CdxDocument, load_cyclonedx_file

CONTAINER_OUT = "/cradlemark-out"


def is_espidf_build(build_dir: str) -> bool:
    return os.path.isfile(os.path.join(build_dir, "project_description.json"))


def load_description(build_dir: str) -> dict:
    path = os.path.join(build_dir, "project_description.json")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as exc:
        raise util.ActionError(f"Could not read {path}: {exc}") from exc


def create_options(include_unused: bool) -> List[str]:
    return [] if include_unused else ["--rem-config", "--rem-unused"]


# --------------------------------------------------------------------------
# Running the tool on the runner
# --------------------------------------------------------------------------

def _tool_env() -> Dict[str, str]:
    env = dict(os.environ)
    env.setdefault("PIP_DISABLE_PIP_VERSION_CHECK", "1")
    env["SBOM_NO_HINT"] = "1"
    return env


def install_tool(version: str, tool_dir: str) -> Tuple[List[str], Dict[str, str]]:
    """Install esp-idf-sbom==version in its own environment; return (command, env)."""
    env = _tool_env()
    python = os.path.join(tool_dir, "bin", "python")
    if os.path.isfile(python):
        result = util.run([python, "-m", "esp_idf_sbom", "--version"], env=env, check=False, capture=True)
        if result.returncode == 0 and version in (result.stdout or ""):
            return [python, "-m", "esp_idf_sbom"], env
    venv = util.run([sys.executable, "-m", "venv", tool_dir], check=False, capture=True)
    if venv.returncode == 0 and os.path.isfile(python):
        util.run([python, "-m", "pip", "install", "--quiet", f"esp-idf-sbom=={version}"], env=env, capture=True)
        return [python, "-m", "esp_idf_sbom"], env
    # No venv module (some minimal images): install into a private directory.
    target = os.path.join(tool_dir, "site")
    util.run(
        [sys.executable, "-m", "pip", "install", "--quiet", "--target", target, f"esp-idf-sbom=={version}"],
        env=dict(env, PIP_BREAK_SYSTEM_PACKAGES="1"),
        capture=True,
    )
    env["PYTHONPATH"] = target + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return [sys.executable, "-m", "esp_idf_sbom"], env


def generate_direct(
    description_path: str, out_dir: str, tool_version: str, tool_dir: str, include_unused: bool
) -> Tuple[str, str]:
    command, env = install_tool(tool_version, tool_dir)
    util.run(command + ["--version"], env=env)
    spdx_path = os.path.join(out_dir, "esp-idf-sbom.spdx.json")
    cdx_path = os.path.join(out_dir, "esp-idf-sbom.cdx.json")
    options = create_options(include_unused)
    util.run(command + ["create", "--format", "spdx-json@2.2", *options, "-o", spdx_path, description_path], env=env)
    util.run(command + ["create", "--format", "cyclonedx-json@1.6", *options, "-o", cdx_path, description_path], env=env)
    return spdx_path, cdx_path


# --------------------------------------------------------------------------
# Running the tool in the ESP-IDF container the build used
# --------------------------------------------------------------------------

def needs_container(description: dict) -> bool:
    for key in ("build_dir", "idf_path", "project_path"):
        path = description.get(key, "")
        if path and not os.path.isdir(path):
            return True
    return False


def _split(path: str) -> List[str]:
    return [part for part in os.path.normpath(path).split(os.sep) if part]


def container_mount(host_build_dir: str, recorded_build_dir: str, workspace: str) -> Tuple[str, str]:
    """Work out which host directory to mount at which container path.

    The build recorded its paths inside the container; the same files are under
    the workspace on the runner. Mount the workspace (or, failing that, the
    deepest common directory) where the build expected it.
    """
    host_build = os.path.realpath(host_build_dir)
    recorded = os.path.normpath(recorded_build_dir)
    if workspace:
        workspace = os.path.realpath(workspace)
        if host_build == workspace or host_build.startswith(workspace + os.sep):
            rel = os.path.relpath(host_build, workspace)
            if rel == ".":
                return workspace, recorded
            suffix = os.sep + rel
            if recorded.endswith(suffix):
                return workspace, recorded[: -len(suffix)] or os.sep
    host_parts, rec_parts = _split(host_build), _split(recorded)
    common = 0
    while (
        common < min(len(host_parts), len(rec_parts))
        and host_parts[-1 - common] == rec_parts[-1 - common]
    ):
        common += 1
    if common == 0:
        raise util.ActionError(
            f"Cannot match the build directory recorded by the build ({recorded}) to {host_build} on the runner.",
            hint="Set build-dir to the build directory inside your repository.",
        )
    host_root = os.sep + os.sep.join(host_parts[: len(host_parts) - common])
    container_root = os.sep + os.sep.join(rec_parts[: len(rec_parts) - common])
    return host_root, container_root


_RELEASE_RE = re.compile(r"^v\d+\.\d+(\.\d+)?(-[a-z0-9.]+)?$")


def pick_image(explicit: str, description: dict) -> str:
    if explicit:
        return explicit
    docker = shutil.which("docker")
    if not docker:
        raise util.ActionError(
            "The build ran in a container, but Docker is not available here to run the SBOM tool the same way.",
            hint="Run this action in the same job as the build, or build with ESP-IDF installed on the runner.",
        )
    result = util.run(
        [docker, "image", "ls", "--format", "{{.Repository}}:{{.Tag}}", "--filter", "reference=espressif/idf"],
        check=False,
        capture=True,
    )
    local = [line.strip() for line in (result.stdout or "").splitlines() if line.strip() and "<none>" not in line]
    revision = str(description.get("git_revision", ""))
    if len(local) == 1:
        return local[0]
    for image in local:
        if image.endswith(":" + revision):
            return image
    if len(local) > 1:
        raise util.ActionError(
            "Several ESP-IDF images are on this runner: " + ", ".join(local) + ".",
            hint="Set esp-idf-image to the one your build used, for example espressif/idf:v5.4.1.",
        )
    if _RELEASE_RE.match(revision):
        return f"espressif/idf:{revision}"
    raise util.ActionError(
        f'Cannot tell which ESP-IDF image the build used (ESP-IDF version "{revision}").',
        hint="Set esp-idf-image to the image your build used, for example espressif/idf:v5.4.1.",
    )


CONTAINER_SCRIPT = r"""
set -eu
git config --global --add safe.directory '*' >/dev/null 2>&1 || true
if python3 -m venv /tmp/cradlemark-sbom >/dev/null 2>&1 \
   && /tmp/cradlemark-sbom/bin/python -m pip install --quiet --disable-pip-version-check "esp-idf-sbom==${CM_TOOL_VERSION}"; then
  SBOM="/tmp/cradlemark-sbom/bin/python -m esp_idf_sbom"
elif python -m esp_idf_sbom --version >/dev/null 2>&1; then
  echo "Using the esp-idf-sbom that comes with this ESP-IDF image"
  SBOM="python -m esp_idf_sbom"
else
  echo "Could not install esp-idf-sbom in the container" >&2
  exit 3
fi
export SBOM_NO_HINT=1
$SBOM --version
$SBOM create --format spdx-json@2.2 ${CM_OPTIONS} -o /cradlemark-out/esp-idf-sbom.spdx.json "${CM_DESCRIPTION}"
$SBOM create --format cyclonedx-json@1.6 ${CM_OPTIONS} -o /cradlemark-out/esp-idf-sbom.cdx.json "${CM_DESCRIPTION}"
git -C "${IDF_PATH:-/opt/esp/idf}" describe --tags --dirty > /cradlemark-out/idf-describe.txt 2>/dev/null || true
chown -R "${CM_UID}:${CM_GID}" /cradlemark-out
"""


def generate_in_container(
    image: str,
    host_build_dir: str,
    description: dict,
    out_dir: str,
    tool_version: str,
    include_unused: bool,
    workspace: str,
) -> Tuple[str, str]:
    recorded_build = description.get("build_dir", "")
    host_root, container_root = container_mount(host_build_dir, recorded_build, workspace)
    container_description = os.path.join(recorded_build, "project_description.json")
    util.info(f"Running esp-idf-sbom in {image}, with {host_root} mounted at {container_root} as during the build.")
    os.makedirs(out_dir, exist_ok=True)
    cmd = [
        shutil.which("docker") or "docker", "run", "--rm",
        "-v", f"{host_root}:{container_root}",
        "-v", f"{os.path.abspath(out_dir)}:{CONTAINER_OUT}",
        "-e", f"CM_TOOL_VERSION={tool_version}",
        "-e", f"CM_OPTIONS={' '.join(create_options(include_unused))}",
        "-e", f"CM_DESCRIPTION={container_description}",
        "-e", f"CM_UID={os.getuid()}",
        "-e", f"CM_GID={os.getgid()}",
        "-w", container_root,
        image, "bash", "-c", CONTAINER_SCRIPT,
    ]
    util.run(cmd)
    describe = os.path.join(out_dir, "idf-describe.txt")
    if os.path.isfile(describe):
        in_image = util.read_text(describe).strip()
        recorded = str(description.get("git_revision", ""))
        if in_image and recorded and in_image != recorded:
            util.warning(
                f"The build recorded ESP-IDF {recorded}, but {image} contains {in_image}. "
                "Set esp-idf-image to the exact image the build used, or the SBOM may list the wrong ESP-IDF files."
            )
        os.remove(describe)
    return (
        os.path.join(out_dir, "esp-idf-sbom.spdx.json"),
        os.path.join(out_dir, "esp-idf-sbom.cdx.json"),
    )


# --------------------------------------------------------------------------
# Product version
# --------------------------------------------------------------------------

def set_product_version(spdx_path: str, cdx_path: str, version: str) -> None:
    """Record the shipped version on the firmware package of both documents."""
    with open(spdx_path, "r", encoding="utf-8") as handle:
        spdx = json.load(handle)
    described = set(spdx.get("documentDescribes") or [])
    described |= {
        r.get("relatedSpdxElement") for r in spdx.get("relationships") or []
        if r.get("spdxElementId") == "SPDXRef-DOCUMENT" and r.get("relationshipType") == "DESCRIBES"
    }
    for package in spdx.get("packages") or []:
        if package.get("SPDXID") in described:
            package["versionInfo"] = version
    with open(spdx_path, "w", encoding="utf-8") as handle:
        json.dump(spdx, handle, indent=2)
    with open(cdx_path, "r", encoding="utf-8") as handle:
        cdx = json.load(handle)
    component = (cdx.get("metadata") or {}).get("component")
    if component is not None:
        component["version"] = version
    with open(cdx_path, "w", encoding="utf-8") as handle:
        json.dump(cdx, handle, indent=2)


# --------------------------------------------------------------------------
# Summary model
# --------------------------------------------------------------------------

def _kind(cdx_type: str) -> str:
    return {
        "application": "application",
        "framework": "framework",
        "operating-system": "operating-system",
        "firmware": "firmware",
    }.get(cdx_type, "library")


def product_from_cyclonedx(doc: CdxDocument, product: Product, build_dir: str, description: dict) -> Product:
    product.toolchain_version = str(description.get("git_revision", "")).lstrip("v")
    if doc.root is not None:
        product.name = product.name or doc.root.name.replace("project-", "", 1)
    image = Image(name=description.get("project_name", "app"), default=True)
    app_bin = description.get("app_bin", "")
    candidates = [
        app_bin,
        os.path.join("bootloader", "bootloader.bin"),
        os.path.join("partition_table", "partition-table.bin"),
    ]
    for rel in candidates:
        path = os.path.join(build_dir, rel) if rel else ""
        if path and os.path.isfile(path):
            image.files.append(ImageFile(name=rel, sha256=util.sha256_file(path), size=os.path.getsize(path)))
    for item in doc.components:
        if item.name == "esp-idf" and item.version:
            product.toolchain_version = item.version
        component = Component(
            key=item.bom_ref or item.name,
            name=item.name,
            version=item.version,
            kind=_kind(item.type),
            supplier=item.supplier,
            purls=[item.purl] if item.purl else [],
            cpes=list(item.cpes),
            license=item.licenses,
        )
        stored = product.add_component(component, image.name)
        image.components.append(stored.key)
    product.images.append(image)
    return product


def generate(
    build_dir: str,
    product: Product,
    out_dir: str,
    tool_version: str,
    tool_dir: str,
    include_unused: bool,
    explicit_image: str,
    workspace: str,
) -> Tuple[Product, str, str]:
    description = load_description(build_dir)
    product.toolchain_version = str(description.get("git_revision", ""))
    if needs_container(description):
        util.info(
            "The paths recorded by the build do not exist on this runner, so the build ran in a container "
            f"(ESP-IDF at {description.get('idf_path')})."
        )
        image = pick_image(explicit_image, description)
        with util.group(f"esp-idf-sbom in {image}"):
            spdx_path, cdx_path = generate_in_container(
                image, build_dir, description, out_dir, tool_version, include_unused, workspace
            )
    else:
        with util.group("esp-idf-sbom"):
            spdx_path, cdx_path = generate_direct(
                os.path.join(build_dir, "project_description.json"), out_dir, tool_version, tool_dir, include_unused
            )
    for path in (spdx_path, cdx_path):
        if not os.path.isfile(path):
            raise util.ActionError(f"esp-idf-sbom did not write {os.path.basename(path)}.")
    product = product_from_cyclonedx(load_cyclonedx_file(cdx_path), product, build_dir, description)
    return product, spdx_path, cdx_path

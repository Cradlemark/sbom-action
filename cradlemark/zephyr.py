"""Zephyr: run ``west spdx`` on every image of a build and merge the result.

Traps this module handles so the user doesn't have to:

* ``west spdx`` needs the CMake file-based API reply, which older Zephyr only
  writes if ``west spdx --init`` ran *before* the build. If the reply is missing,
  the action requests it and re-runs CMake's configure step (no rebuild).
* With sysbuild, ``west spdx -d build`` fails with a misleading message; the
  documents must be generated per image (``build/<image>``). The action reads
  ``domains.yaml`` and covers every image: application, MCUboot, network core.
* ``CONFIG_BUILD_OUTPUT_META`` must be enabled. The action checks each image and
  says exactly which line to add.
* Zephyr 3.7 and earlier record the kernel only by git commit, without a version,
  CPE or supplier, so vulnerability databases cannot match it. The action adds
  those from the build's own version file and marks them as added.
* Every module in the west workspace appears in the toolchain documents, used or
  not. By default the product SBOM keeps the modules that contributed code.
"""

from __future__ import annotations

import glob
import os
import re
import shutil
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from . import util
from .model import Component, Image, ImageFile, Product
from .spdx import SpdxDocument, SpdxPackage, clean, load_spdx_file

ZEPHYR_CPE_PREFIX = "cpe:2.3:o:zephyrproject:zephyr"
ZEPHYR_SUPPLIER = "Organization: The Zephyr Project"

# Build outputs to fingerprint, most specific first. The first one found is
# recorded as the image's hash; all of them are listed.
IMAGE_OUTPUTS = (
    "zephyr.signed.bin",
    "zephyr.signed.hex",
    "zephyr.bin",
    "zephyr.hex",
    "zephyr.uf2",
    "zephyr.elf",
    "zephyr.exe",
)
PRODUCT_OUTPUTS = ("merged.hex", "merged_domains.hex", "dfu_application.zip")

META_HINT = (
    "Add CONFIG_BUILD_OUTPUT_META=y to the application's prj.conf, or pass it on the command line: "
    "west build ... -- -DCONFIG_BUILD_OUTPUT_META=y. Then build again."
)
META_HINT_IMAGE = (
    "This is a sysbuild image. In your application directory, add the line CONFIG_BUILD_OUTPUT_META=y to "
    "sysbuild/{image}.conf (create the file if needed), or pass -D{image}_CONFIG_BUILD_OUTPUT_META=y to west "
    "build. Then build again."
)


@dataclass
class ZephyrImage:
    name: str
    build_dir: str
    default: bool = False


# --------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------

def is_zephyr_build(build_dir: str) -> bool:
    if os.path.isfile(os.path.join(build_dir, "domains.yaml")):
        return True
    if os.path.isfile(os.path.join(build_dir, "zephyr", ".config")):
        return True
    cache = util.parse_cmake_cache(os.path.join(build_dir, "CMakeCache.txt"))
    return "ZEPHYR_BASE" in cache or "APP_DIR" in cache


def parse_domains_yaml(text: str) -> Tuple[str, List[Tuple[str, str]]]:
    """Read the default image and the (name, build_dir) list from domains.yaml.

    The file is small and machine-written, so a line-based reader is enough and
    keeps the action free of third-party dependencies.
    """
    default = ""
    domains: List[Tuple[str, str]] = []
    section = ""
    current_name: Optional[str] = None
    current_dir = ""

    def flush():
        nonlocal current_name, current_dir
        if current_name:
            domains.append((current_name, current_dir))
        current_name, current_dir = None, ""

    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if not raw.startswith((" ", "\t", "-")):
            flush()
            key, _, value = line.partition(":")
            section = key.strip()
            if section == "default":
                default = _yaml_scalar(value)
            continue
        if section != "domains":
            continue
        item = line.strip()
        if item.startswith("- "):
            flush()
            item = item[2:].strip()
        key, _, value = item.partition(":")
        key = key.strip()
        if key == "name":
            current_name = _yaml_scalar(value)
        elif key == "build_dir":
            current_dir = _yaml_scalar(value)
    flush()
    return default, domains


def _yaml_scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    return value


def discover_images(build_dir: str) -> List[ZephyrImage]:
    domains_file = os.path.join(build_dir, "domains.yaml")
    if os.path.isfile(domains_file):
        default, domains = parse_domains_yaml(util.read_text(domains_file))
        images = []
        for name, recorded_dir in domains:
            candidate = os.path.join(build_dir, name)
            # Prefer the directory next to domains.yaml: the recorded path is
            # absolute and may come from another machine or container.
            path = candidate if os.path.isdir(candidate) else recorded_dir
            if not os.path.isdir(path):
                util.warning(f'Sysbuild image "{name}" has no build directory at {candidate}; skipping it.')
                continue
            images.append(ZephyrImage(name=name, build_dir=path, default=(name == default)))
        if not images:
            raise util.ActionError(f"No image build directories found for the sysbuild build in {build_dir}.")
        if not any(image.default for image in images):
            images[0].default = True
        return images

    cache = util.parse_cmake_cache(os.path.join(build_dir, "CMakeCache.txt"))
    app_dir = cache.get("APPLICATION_SOURCE_DIR") or cache.get("APP_DIR") or build_dir
    return [ZephyrImage(name=os.path.basename(os.path.normpath(app_dir)) or "app", build_dir=build_dir, default=True)]


# --------------------------------------------------------------------------
# Preparing an image and running west spdx
# --------------------------------------------------------------------------

def kconfig_value(build_dir: str, option: str) -> Optional[str]:
    config = os.path.join(build_dir, "zephyr", ".config")
    if not os.path.isfile(config):
        return None
    prefix = option + "="
    for line in util.read_text(config).splitlines():
        if line.startswith(prefix):
            return line[len(prefix):].strip().strip('"')
    return None


def has_file_api_reply(build_dir: str) -> bool:
    reply = os.path.join(build_dir, ".cmake", "api", "v1", "reply")
    return bool(glob.glob(os.path.join(reply, "codemodel-v2-*.json")))


def request_file_api(build_dir: str) -> None:
    query = os.path.join(build_dir, ".cmake", "api", "v1", "query")
    os.makedirs(query, exist_ok=True)
    for name in ("codemodel-v2", "toolchains-v1"):
        path = os.path.join(query, name)
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8"):
                pass


def prepare_image(image: ZephyrImage) -> Dict[str, str]:
    """Check an image is ready for west spdx; fix what can be fixed safely."""
    cache = util.parse_cmake_cache(os.path.join(image.build_dir, "CMakeCache.txt"))
    if not cache:
        raise util.ActionError(
            f'"{image.build_dir}" has no CMakeCache.txt, so it is not a finished Zephyr build.',
            hint="Run this action after west build, in the same job, and point build-dir at the build directory.",
        )
    if kconfig_value(image.build_dir, "CONFIG_BUILD_OUTPUT_META") != "y":
        raise util.ActionError(
            f'Image "{image.name}" was built without CONFIG_BUILD_OUTPUT_META, which west spdx needs.',
            hint=META_HINT if image.default else META_HINT_IMAGE.format(image=image.name),
        )
    meta = cache.get("KERNEL_META_PATH") or os.path.join(image.build_dir, "zephyr", "zephyr.meta")
    if not os.path.isfile(meta) and not os.path.isfile(os.path.join(image.build_dir, "zephyr", "zephyr.meta")):
        raise util.ActionError(
            f'Image "{image.name}" has no zephyr.meta file; the build did not finish.',
            hint="Make sure west build completed successfully before this step.",
        )

    if not has_file_api_reply(image.build_dir):
        util.info(
            f'Image "{image.name}": the CMake file-based API reply is missing (no "west spdx --init" before the '
            "build). Requesting it and re-running the CMake configure step; nothing is rebuilt."
        )
        request_file_api(image.build_dir)
        cmake = cache.get("CMAKE_COMMAND") or shutil.which("cmake") or "cmake"
        util.run([cmake, image.build_dir], capture=True)
        if not has_file_api_reply(image.build_dir):
            raise util.ActionError(
                f'CMake did not write the file-based API reply for image "{image.name}".',
                hint=f'Run "west spdx --init -d {image.build_dir}" before west build as a workaround.',
            )
    return cache


def find_west_topdir(start: str) -> str:
    path = os.path.abspath(start)
    while True:
        if os.path.isdir(os.path.join(path, ".west")):
            return path
        parent = os.path.dirname(path)
        if parent == path:
            return ""
        path = parent


def west_command(cache: Dict[str, str]) -> List[str]:
    """Prefer the Python environment that ran west for the build."""
    python = cache.get("WEST_PYTHON", "")
    if python and os.path.isfile(python) and os.access(python, os.X_OK):
        probe = util.run([python, "-m", "west", "--version"], check=False, capture=True)
        if probe.returncode == 0:
            return [python, "-m", "west"]
    west = shutil.which("west")
    if west:
        return [west]
    raise util.ActionError(
        "west is not available in this job.",
        hint="Run this action in the same job (and container, if any) as your Zephyr build.",
    )


def run_west_spdx(image: ZephyrImage, cache: Dict[str, str], out_dir: str) -> List[str]:
    if os.path.isdir(out_dir):
        shutil.rmtree(out_dir)
    os.makedirs(out_dir)
    zephyr_base = cache.get("ZEPHYR_BASE", "")
    topdir = cache.get("WEST_TOPDIR") or find_west_topdir(zephyr_base or image.build_dir) or None
    env = dict(os.environ)
    if zephyr_base and "ZEPHYR_BASE" not in env:
        env["ZEPHYR_BASE"] = zephyr_base
    cmd = west_command(cache) + ["spdx", "-d", os.path.abspath(image.build_dir), "-s", os.path.abspath(out_dir)]
    util.run(cmd, cwd=topdir, env=env, capture=True)
    files = sorted(glob.glob(os.path.join(out_dir, "*.spdx")))
    if not files:
        raise util.ActionError(f'west spdx wrote no SPDX documents for image "{image.name}".')
    return files


# --------------------------------------------------------------------------
# Versions and identifiers
# --------------------------------------------------------------------------

def read_version_file(directory: str) -> str:
    """The version in a Zephyr-style VERSION file (Zephyr, nRF Connect SDK), or ""."""
    version_file = os.path.join(directory, "VERSION") if directory else ""
    if not (version_file and os.path.isfile(version_file)):
        return ""
    fields: Dict[str, str] = {}
    for line in util.read_text(version_file).splitlines():
        key, sep, value = line.partition("=")
        if sep:
            fields[key.strip()] = value.strip()
    try:
        version = f"{int(fields['VERSION_MAJOR'])}.{int(fields['VERSION_MINOR'])}.{int(fields['PATCHLEVEL'])}"
    except (KeyError, ValueError):
        return ""
    extra = fields.get("EXTRAVERSION", "")
    return f"{version}-{extra}" if extra else version


def read_zephyr_version(zephyr_base: str, build_dir: str = "") -> str:
    version = read_version_file(zephyr_base)
    if version or not build_dir:
        return version
    for header in (
        os.path.join(build_dir, "zephyr", "include", "generated", "zephyr", "version.h"),
        os.path.join(build_dir, "zephyr", "include", "generated", "version.h"),
    ):
        if os.path.isfile(header):
            match = re.search(r'KERNEL_VERSION_STRING\s+"([^"]+)"', util.read_text(header))
            if match:
                return match.group(1)
    return ""


def zephyr_cpe(version: str) -> str:
    if not version:
        return ""
    release, _, update = version.partition("-")
    return f"{ZEPHYR_CPE_PREFIX}:{release}:{update or '-'}:*:*:*:*:*:*"


# Zephyr's module script appends "-dirty" (uncommitted changes) and "-off" (the
# checkout differs from the manifest, or the git remote is ambiguous) to the commit.
_SHA_RE = re.compile(r"^[0-9a-f]{7,40}(?:-dirty)?(?:-off)?$")
_REPO_RE = re.compile(r"^(?:git\+)?https?://(?P<host>[^/]+)/(?P<owner>[^/]+)/(?P<repo>[^/@#]+?)(?:\.git)?(?:@(?P<rev>[^#]+))?$")


def looks_like_commit(version: str) -> bool:
    return bool(_SHA_RE.match(version or ""))


def drop_off_marker(version: str) -> str:
    """Remove west's "-off" workspace marker from a commit version: it isn't part of the version."""
    if looks_like_commit(version) and version.endswith("-off"):
        return version[: -len("-off")]
    return version


def module_dirs(build_dir: str) -> Dict[str, str]:
    """Module name -> source directory, from the image's zephyr_modules.txt."""
    path = os.path.join(build_dir, "zephyr_modules.txt")
    dirs: Dict[str, str] = {}
    if os.path.isfile(path):
        for line in util.read_text(path).splitlines():
            fields = re.findall(r'"([^"]*)"', line)
            if len(fields) >= 2:
                dirs[fields[0]] = fields[1]
    return dirs


# Modules that carry a release version in a Zephyr-style VERSION file, used when
# west spdx only gives a commit. "nrf" is the nRF Connect SDK itself.
VERSIONED_MODULES = ("nrf",)


def repo_from_location(location: str) -> Optional[dict]:
    match = _REPO_RE.match(location or "")
    return match.groupdict() if match else None


def purl_from_location(location: str) -> str:
    repo = repo_from_location(location)
    if not repo or repo["host"].lower() not in ("github.com", "gitlab.com", "bitbucket.org"):
        return ""
    kind = repo["host"].split(".")[0].lower()
    purl = f"pkg:{kind}/{repo['owner'].lower()}/{repo['repo'].lower()}"
    if repo.get("rev"):
        purl += f"@{repo['rev']}"
    return purl


def supplier_from_location(location: str) -> str:
    repo = repo_from_location(location)
    if not repo:
        return ""
    if repo["owner"].lower() == "zephyrproject-rtos":
        return ZEPHYR_SUPPLIER
    return f"Organization: {repo['owner']}"


# --------------------------------------------------------------------------
# Merging the toolchain documents into a product
# --------------------------------------------------------------------------

def _split_role(name: str) -> Tuple[str, str]:
    for suffix, role in (("-sources", "sources"), ("-deps", "deps")):
        if name.endswith(suffix):
            return name[: -len(suffix)], role
    return name, "other"


def _first(*values: str) -> str:
    for value in values:
        value = clean(value)
        if value:
            return value
    return ""


def components_from_documents(
    docs: List[SpdxDocument],
    image: ZephyrImage,
    product: Product,
    zephyr_version: str,
    include_unused: bool,
    module_versions: Optional[Dict[str, str]] = None,
) -> Tuple[List[Component], List[str]]:
    """Turn the documents of one image into components; return (components, excluded names)."""
    groups: Dict[str, Dict[str, SpdxPackage]] = {}
    for doc in docs:
        if doc.name == "build":
            continue  # build targets (libraries), not components
        for package in doc.packages:
            base, role = _split_role(package.name)
            groups.setdefault(base, {})[role] = package

    components: List[Component] = []
    excluded: List[str] = []
    for base, roles in groups.items():
        sources = roles.get("sources")
        deps = roles.get("deps")
        other = roles.get("other")
        packages = [p for p in (deps, sources, other) if p is not None]
        files = len(sources.file_ids) if sources else (len(other.file_ids) if other else 0)
        purls: List[str] = []
        cpes: List[str] = []
        for package in packages:
            purls += package.purls
            cpes += package.cpes
        location = _first(*(p.download_location for p in packages))
        version = drop_off_marker(_first(*(p.version for p in packages)))
        supplier = _first(*(p.supplier for p in packages))
        license_ = _first(sources.license_concluded if sources else "", other.license_concluded if other else "")

        if base == "app":
            name = product.name if image.default else image.name
            component = Component(
                key=f"app:{image.name}",
                name=name,
                version=product.version if image.default else "",
                kind="application",
                supplier=product.supplier if image.default else supplier,
                license=license_,
                description="Application code" + ("" if image.default else f" of the {image.name} image"),
                files=files,
            )
            components.append(component)
            continue

        if base == "sdk":
            continue  # only present with --include-sdk; toolchains are out of scope for now

        component = Component(
            key="zephyr" if base == "zephyr" else f"module:{base}",
            name=base,
            version=version,
            kind="operating-system" if base == "zephyr" else "library",
            supplier=supplier,
            purls=util.unique(purls),
            cpes=util.unique(cpes),
            license=license_,
            download_location=location,
            files=files,
        )

        if base == "zephyr":
            if (not component.version or looks_like_commit(component.version)) and zephyr_version:
                component.version = zephyr_version
                component.enriched.append("version")
            if not component.cpes and component.version and not looks_like_commit(component.version):
                component.cpes.append(zephyr_cpe(component.version))
                component.enriched.append("CPE")
        elif module_versions and module_versions.get(base) and (
            not component.version or looks_like_commit(component.version)
        ):
            component.version = module_versions[base]
            component.enriched.append("version")
        if not component.supplier and location:
            component.supplier = supplier_from_location(location)
            if component.supplier:
                component.enriched.append("supplier")
        if not component.purls and location:
            purl = purl_from_location(location)
            if purl:
                component.purls.append(purl)
                component.enriched.append("purl")

        if base != "zephyr" and files == 0 and not include_unused:
            excluded.append(base)
            continue
        components.append(component)
    return components, excluded


def image_outputs(build_dir: str) -> List[ImageFile]:
    files = []
    for name in IMAGE_OUTPUTS:
        path = os.path.join(build_dir, "zephyr", name)
        if os.path.isfile(path):
            files.append(ImageFile(name=name, sha256=util.sha256_file(path), size=os.path.getsize(path)))
    return files


def product_outputs(build_dir: str) -> List[ImageFile]:
    files = []
    for name in PRODUCT_OUTPUTS:
        path = os.path.join(build_dir, name)
        if os.path.isfile(path):
            files.append(ImageFile(name=name, sha256=util.sha256_file(path), size=os.path.getsize(path)))
    return files


def generate(build_dir: str, product: Product, raw_dir: str, include_unused: bool) -> Product:
    images = discover_images(build_dir)
    util.info(
        "Images: " + ", ".join(f"{i.name}{' (application)' if i.default else ''}" for i in images)
    )
    excluded_all: List[str] = []
    # Sysbuild images of older Zephyr versions don't record which Python ran west;
    # the top-level sysbuild cache does.
    top_cache = util.parse_cmake_cache(os.path.join(build_dir, "CMakeCache.txt"))
    for image in images:
        with util.group(f"west spdx: {image.name}"):
            cache = prepare_image(image)
            for key in ("WEST_PYTHON", "WEST_TOPDIR"):
                if not cache.get(key) and top_cache.get(key):
                    cache[key] = top_cache[key]
            out_dir = os.path.join(raw_dir, image.name)
            files = run_west_spdx(image, cache, out_dir)
            docs = [load_spdx_file(path) for path in files]
            version = read_zephyr_version(cache.get("ZEPHYR_BASE", ""), image.build_dir)
            if image.default and version:
                product.toolchain_version = version
            dirs = module_dirs(image.build_dir)
            module_versions = {name: read_version_file(dirs[name]) for name in VERSIONED_MODULES if name in dirs}
            components, excluded = components_from_documents(
                docs, image, product, version, include_unused, module_versions
            )
            entry = Image(name=image.name, default=image.default, files=image_outputs(image.build_dir),
                          board=cache.get("BOARD", ""))
            for component in components:
                stored = product.add_component(component, image.name)
                entry.components.append(stored.key)
            product.images.append(entry)
            excluded_all += [name for name in excluded if name not in excluded_all]
            util.info(f"{len(components)} components, {len(excluded)} unused modules left out")

    product.files = product_outputs(build_dir)
    used = {c.name for c in product.components.values()}
    product.excluded = sorted(name for name in excluded_all if name not in used)
    product.images.sort(key=lambda i: (not i.default, i.name))
    return product

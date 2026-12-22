import glob
import os
import re

import pytest
from conftest import fixture

from cradlemark import util, zephyr
from cradlemark.model import Product
from cradlemark.spdx import load_spdx_file


def docs(name):
    return [load_spdx_file(p) for p in sorted(glob.glob(fixture(name, "*.spdx")))]


def product():
    return Product(name="air-quality-sensor", version="2.4.1", supplier="acme", toolchain="Zephyr")


def test_parse_domains_yaml():
    default, domains = zephyr.parse_domains_yaml(open(fixture("zephyr-main", "domains.yaml")).read())
    assert default == "zmulti"
    assert [name for name, _ in domains] == ["zmulti", "netcore"]
    assert domains[1][1].endswith("/zmain-multi/netcore")


def test_parse_domains_yaml_quotes_and_comments():
    text = """# generated
default: 'app'
build_dir: "/b"
domains:
  - name: "app"  # the application
    build_dir: /b/app
  - name: mcuboot
    build_dir: '/b/mcuboot'
flash_order:
  - mcuboot
  - app
"""
    default, domains = zephyr.parse_domains_yaml(text)
    assert default == "app"
    assert domains == [("app", "/b/app"), ("mcuboot", "/b/mcuboot")]


def test_components_keep_linked_modules_only():
    image = zephyr.ZephyrImage(name="zcrypto", build_dir="/b", default=True)
    components, excluded = zephyr.components_from_documents(docs("zephyr-main"), image, product(), "4.5.99", False)
    by_name = {c.name: c for c in components}
    assert set(by_name) == {"air-quality-sensor", "zephyr", "littlefs"}
    assert excluded == ["mbedtls"]
    assert by_name["air-quality-sensor"].kind == "application"
    assert by_name["air-quality-sensor"].version == "2.4.1"
    assert by_name["zephyr"].kind == "operating-system"
    assert by_name["zephyr"].enriched == []  # Zephyr main records everything itself


def test_components_all_keeps_unused_modules_with_curated_ids():
    image = zephyr.ZephyrImage(name="zcrypto", build_dir="/b", default=True)
    components, excluded = zephyr.components_from_documents(docs("zephyr-main"), image, product(), "4.5.99", True)
    mbedtls = next(c for c in components if c.name == "mbedtls")
    assert excluded == []
    assert mbedtls.version == "4.1.2"
    assert mbedtls.cpes == ["cpe:2.3:a:trustedfirmware:mbed_tls:4.1.2:*:*:*:*:*:*:*"]


def test_zephyr_37_kernel_is_enriched_and_marked():
    image = zephyr.ZephyrImage(name="zapp", build_dir="/b", default=True)
    components, _ = zephyr.components_from_documents(docs("zephyr-3.7"), image, product(), "3.7.2", False)
    kernel = next(c for c in components if c.name == "zephyr")
    assert kernel.version == "3.7.2"
    assert kernel.cpes == ["cpe:2.3:o:zephyrproject:zephyr:3.7.2:-:*:*:*:*:*:*"]
    assert kernel.purls[0].startswith("pkg:github/zephyrproject-rtos/zephyr@")
    assert kernel.supplier == "Organization: The Zephyr Project"
    assert set(kernel.enriched) == {"version", "CPE", "supplier", "purl"}


def test_secondary_image_app_is_named_after_the_image():
    image = zephyr.ZephyrImage(name="mcuboot", build_dir="/b", default=False)
    components, _ = zephyr.components_from_documents(docs("zephyr-main"), image, product(), "4.5.99", False)
    app = next(c for c in components if c.kind == "application")
    assert app.name == "mcuboot" and app.key == "app:mcuboot" and app.version == ""


def test_zephyr_cpe_keeps_prerelease_in_update_field():
    assert zephyr.zephyr_cpe("4.4.0-rc3") == "cpe:2.3:o:zephyrproject:zephyr:4.4.0:rc3:*:*:*:*:*:*"
    assert zephyr.zephyr_cpe("3.7.2") == "cpe:2.3:o:zephyrproject:zephyr:3.7.2:-:*:*:*:*:*:*"
    assert zephyr.zephyr_cpe("") == ""


def test_read_zephyr_version(tmp_path):
    (tmp_path / "VERSION").write_text(
        "VERSION_MAJOR = 3\nVERSION_MINOR = 7\nPATCHLEVEL = 2\nVERSION_TWEAK = 0\nEXTRAVERSION =\n"
    )
    assert zephyr.read_zephyr_version(str(tmp_path)) == "3.7.2"
    (tmp_path / "VERSION").write_text("VERSION_MAJOR = 4\nVERSION_MINOR = 4\nPATCHLEVEL = 0\nEXTRAVERSION = rc3\n")
    assert zephyr.read_zephyr_version(str(tmp_path)) == "4.4.0-rc3"


def test_identifiers_from_download_location():
    location = "git+https://github.com/zephyrproject-rtos/littlefs@e9a8638fc228e43a3156ed3ac602229af3e3c1d5"
    expected = "pkg:github/zephyrproject-rtos/littlefs@e9a8638fc228e43a3156ed3ac602229af3e3c1d5"
    assert zephyr.purl_from_location(location) == expected
    assert zephyr.supplier_from_location(location) == "Organization: The Zephyr Project"
    assert zephyr.supplier_from_location("git+https://github.com/nrfconnect/sdk-nrf.git@v3.1.0") == "Organization: nrfconnect"
    assert zephyr.purl_from_location("git+https://git.example.com/a/b.git@1") == ""


def _fake_image(root, name, meta=True, reply=True):
    build = root / name
    (build / "zephyr").mkdir(parents=True)
    (build / "CMakeCache.txt").write_text("ZEPHYR_BASE:PATH=/z\nBOARD:STRING=nrf52840dk/nrf52840\n")
    config = "CONFIG_BUILD_OUTPUT_META=y\n" if meta else "# CONFIG_BUILD_OUTPUT_META is not set\n"
    (build / "zephyr" / ".config").write_text(config)
    if meta:
        (build / "zephyr" / "zephyr.meta").write_text("zephyr: {}\n")
    if reply:
        reply_dir = build / ".cmake" / "api" / "v1" / "reply"
        reply_dir.mkdir(parents=True)
        (reply_dir / "codemodel-v2-abc.json").write_text("{}")
    return build


def test_discover_sysbuild_images(tmp_path):
    _fake_image(tmp_path, "app")
    _fake_image(tmp_path, "mcuboot")
    (tmp_path / "domains.yaml").write_text(
        "default: app\nbuild_dir: /elsewhere\ndomains:\n  - name: app\n    build_dir: /elsewhere/app\n"
        "  - name: mcuboot\n    build_dir: /elsewhere/mcuboot\n"
    )
    images = zephyr.discover_images(str(tmp_path))
    assert [(i.name, i.default) for i in images] == [("app", True), ("mcuboot", False)]
    assert images[1].build_dir == str(tmp_path / "mcuboot")  # the local directory wins over the recorded path


def test_missing_meta_gives_image_specific_fix(tmp_path):
    _fake_image(tmp_path, "netcore", meta=False)
    with pytest.raises(util.ActionError) as error:
        zephyr.prepare_image(zephyr.ZephyrImage("netcore", str(tmp_path / "netcore"), default=False))
    assert "sysbuild/netcore.conf" in error.value.hint
    with pytest.raises(util.ActionError) as error:
        zephyr.prepare_image(zephyr.ZephyrImage("netcore", str(tmp_path / "netcore"), default=True))
    assert "prj.conf" in error.value.hint


def test_ready_image_needs_no_reconfigure(tmp_path):
    build = _fake_image(tmp_path, "app")
    cache = zephyr.prepare_image(zephyr.ZephyrImage("app", str(build), default=True))
    assert cache["BOARD"] == "nrf52840dk/nrf52840"
    assert not (build / ".cmake" / "api" / "v1" / "query").exists()


def test_image_outputs_are_hashed_most_specific_first(tmp_path):
    build = _fake_image(tmp_path, "app")
    (build / "zephyr" / "zephyr.elf").write_bytes(b"elf")
    (build / "zephyr" / "zephyr.signed.bin").write_bytes(b"signed")
    files = zephyr.image_outputs(str(build))
    assert [f.name for f in files] == ["zephyr.signed.bin", "zephyr.elf"]
    assert files[0].sha256 == util.sha256_file(str(build / "zephyr" / "zephyr.signed.bin"))


# nRF Connect SDK v3.4.3 (Zephyr 4.4.2), nrf52840dk/nrf52840 with MCUboot: the
# application image's west spdx output, paths replaced.
NCS_ZEPHYR_COMMIT = "d3802faa1ae4b60a4434cd87329bd100164d8a91"


def test_ncs_components_name_nordic_forks_and_sdk_version():
    image = zephyr.ZephyrImage(name="ncs-app", build_dir="/b", default=True)
    components, _ = zephyr.components_from_documents(
        docs("ncs-3.4"), image, product(), "4.4.2", False, {"nrf": "3.4.3"}
    )
    by_name = {c.name: c for c in components}
    kernel = by_name["zephyr"]
    assert kernel.version == "4.4.2"
    assert kernel.cpes == ["cpe:2.3:o:zephyrproject:zephyr:4.4.2:-:*:*:*:*:*:*"]
    assert kernel.purls == [f"pkg:github/nrfconnect/sdk-zephyr@{NCS_ZEPHYR_COMMIT}"]
    assert kernel.supplier == "Organization: nrfconnect"
    sdk = by_name["nrf"]
    assert sdk.version == "3.4.3" and "version" in sdk.enriched
    assert sdk.purls[0].startswith("pkg:github/nrfconnect/sdk-nrf@")
    assert by_name["hal_nordic"].purls[0].startswith("pkg:github/nrfconnect/sdk-hal_nordic@")


def test_off_marker_is_dropped_and_never_becomes_a_cpe(tmp_path):
    # A workspace cloned with a partial-clone filter has a second git remote; Zephyr's
    # module script then marks every commit "-off" and gives no download location.
    for path in glob.glob(fixture("ncs-3.4", "*.spdx")):
        text = open(path).read()
        text = re.sub(r"^(PackageVersion: [0-9a-f]{40})$", r"\1-off", text, flags=re.M)
        text = re.sub(r"^PackageDownloadLocation: git\+\S+$", "PackageDownloadLocation: NOASSERTION", text, flags=re.M)
        (tmp_path / os.path.basename(path)).write_text(text)
    off_docs = [load_spdx_file(str(p)) for p in sorted(tmp_path.glob("*.spdx"))]
    image = zephyr.ZephyrImage(name="ncs-app", build_dir="/b", default=True)
    components, _ = zephyr.components_from_documents(off_docs, image, product(), "4.4.2", False)
    by_name = {c.name: c for c in components}
    assert by_name["zephyr"].version == "4.4.2"
    assert by_name["zephyr"].cpes == ["cpe:2.3:o:zephyrproject:zephyr:4.4.2:-:*:*:*:*:*:*"]
    assert not by_name["hal_nordic"].version.endswith("-off")
    assert zephyr.looks_like_commit(by_name["hal_nordic"].version)


def test_commit_markers():
    assert zephyr.looks_like_commit("971c04e887fccbeabab23037f5ba238bef789adc-dirty-off")
    assert zephyr.drop_off_marker("971c04e8-off") == "971c04e8"
    assert zephyr.drop_off_marker("971c04e8-dirty") == "971c04e8-dirty"
    assert zephyr.drop_off_marker("4.4.2") == "4.4.2"
    assert not zephyr.looks_like_commit("4.4.2")


def test_sdk_version_from_module_directory(tmp_path):
    nrf = tmp_path / "nrf"
    nrf.mkdir()
    (nrf / "VERSION").write_text(
        "VERSION_MAJOR = 3\nVERSION_MINOR = 4\nPATCHLEVEL = 3\nVERSION_TWEAK = 0\nEXTRAVERSION =\nVERSION_METADATA = lts\n"
    )
    (tmp_path / "zephyr_modules.txt").write_text(
        f'"nrf":"{nrf}":"{nrf}"\n"nrfxlib":"/ncs/nrfxlib":"${{ZEPHYR_NRFXLIB_CMAKE_DIR}}"\n'
    )
    dirs = zephyr.module_dirs(str(tmp_path))
    assert dirs == {"nrf": str(nrf), "nrfxlib": "/ncs/nrfxlib"}
    assert zephyr.read_version_file(dirs["nrf"]) == "3.4.3"
    assert zephyr.read_version_file(str(tmp_path)) == ""

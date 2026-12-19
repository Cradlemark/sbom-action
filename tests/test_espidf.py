import json
import shutil

import pytest
from conftest import fixture

from cradlemark import espidf, util


def test_mount_maps_workspace_to_container_path():
    host, container = espidf.container_mount(
        "/home/runner/work/fw/fw/firmware/build", "/app/acme/fw/firmware/build", "/home/runner/work/fw/fw"
    )
    assert (host, container) == ("/home/runner/work/fw/fw", "/app/acme/fw")


def test_mount_with_build_at_workspace_root():
    host, container = espidf.container_mount("/ws/build", "/app/acme/fw/build", "/ws")
    assert (host, container) == ("/ws", "/app/acme/fw")


def test_mount_falls_back_to_common_suffix():
    host, container = espidf.container_mount("/data/src/fw/build", "/project/fw/build", "/somewhere/else")
    assert (host, container) == ("/data/src", "/project")


def test_mount_fails_clearly_without_a_match():
    with pytest.raises(util.ActionError):
        espidf.container_mount("/a/b", "/c/d", "")


def test_needs_container(tmp_path):
    assert espidf.needs_container({"build_dir": "/app/acme/fw/build", "idf_path": "/opt/esp/idf"})
    assert not espidf.needs_container({"build_dir": str(tmp_path), "idf_path": str(tmp_path)})


def test_explicit_image_wins():
    assert espidf.pick_image("espressif/idf:v5.4.1", {"git_revision": "v5.2"}) == "espressif/idf:v5.4.1"


def test_create_options():
    assert espidf.create_options(False) == ["--rem-config", "--rem-unused"]
    assert espidf.create_options(True) == []


def test_set_product_version(tmp_path):
    spdx = tmp_path / "s.json"
    cdx = tmp_path / "c.json"
    shutil.copy(fixture("esp-idf", "esp-idf-sbom.spdx.json"), spdx)
    shutil.copy(fixture("esp-idf", "esp-idf-sbom.cdx.json"), cdx)
    espidf.set_product_version(str(spdx), str(cdx), "2.4.1")
    spdx_doc = json.loads(spdx.read_text())
    root = [p for p in spdx_doc["packages"] if p["SPDXID"] == "SPDXRef-PROJECT-hello-world"][0]
    assert root["versionInfo"] == "2.4.1"
    assert json.loads(cdx.read_text())["metadata"]["component"]["version"] == "2.4.1"
    esp_idf = [p for p in spdx_doc["packages"] if p["name"] == "esp-idf"][0]
    assert esp_idf["versionInfo"] == "6.3.0"  # other packages untouched


def test_product_from_cyclonedx(tmp_path):
    from cradlemark.model import Product
    from cradlemark.spdx import load_cyclonedx_file

    (tmp_path / "hello_world.bin").write_bytes(b"app")
    product = Product(name="hello_world", version="1", toolchain="ESP-IDF")
    doc = load_cyclonedx_file(fixture("esp-idf", "esp-idf-sbom.cdx.json"))
    espidf.product_from_cyclonedx(doc, product, str(tmp_path), {"project_name": "hello_world", "app_bin": "hello_world.bin"})
    assert product.toolchain_version == "6.3.0"
    assert product.images[0].files[0].name == "hello_world.bin"
    assert "freertos" in {c.name for c in product.components.values()}

import json

import pytest

from cradlemark import model
from cradlemark.model import Component, Image, ImageFile, Product


def sample_product():
    product = Product(name="air-quality-sensor", version="2.4.1", supplier="acme", toolchain="Zephyr",
                      toolchain_version="3.7.2")
    app_image = Image(name="app", default=True, board="nrf52840dk/nrf52840",
                      files=[ImageFile("zephyr.signed.bin", "a" * 64, 10), ImageFile("zephyr.elf", "b" * 64, 20)])
    boot_image = Image(name="mcuboot", files=[ImageFile("zephyr.bin", "c" * 64, 5)])
    product.images = [app_image, boot_image]
    entries = [
        (Component(key="app:app", name="air-quality-sensor", version="2.4.1", kind="application",
                   supplier="acme", license="Apache-2.0"), "app"),
        (Component(key="zephyr", name="zephyr", version="3.7.2", kind="operating-system",
                   supplier="Organization: The Zephyr Project",
                   purls=["pkg:github/zephyrproject-rtos/zephyr@abc"],
                   cpes=["cpe:2.3:o:zephyrproject:zephyr:3.7.2:-:*:*:*:*:*:*"],
                   license="Apache-2.0 AND BSD-3-Clause",
                   download_location="git+https://github.com/zephyrproject-rtos/zephyr.git@abc",
                   enriched=["version", "CPE"]), "app"),
        (Component(key="zephyr", name="zephyr", version="3.7.2", kind="operating-system"), "mcuboot"),
        (Component(key="module:mcuboot", name="mcuboot", version="2.1.0",
                   cpes=["cpe:2.3:a:mcuboot:mcuboot:2.1.0:*:*:*:*:*:*:*"]), "mcuboot"),
    ]
    for component, image in entries:
        stored = product.add_component(component, image)
        target = app_image if image == "app" else boot_image
        target.components.append(stored.key)
    product.files = [ImageFile("merged.hex", "d" * 64, 30)]
    return product


def test_components_are_shared_between_images():
    product = sample_product()
    assert product.components["zephyr"].images == ["app", "mcuboot"]
    assert len(product.components) == 3


def test_spdx_structure():
    doc = model.to_spdx(sample_product(), "2026-12-19T10:00:00Z")
    assert doc["spdxVersion"] == "SPDX-2.3"
    root = doc["packages"][0]
    assert root["primaryPackagePurpose"] == "FIRMWARE"
    assert root["checksums"][0]["checksumValue"] == "d" * 64
    names = [p["name"] for p in doc["packages"]]
    assert names.count("zephyr") == 1
    kernel = next(p for p in doc["packages"] if p["name"] == "zephyr")
    assert "Added by cradlemark-sbom-action" in kernel["comment"]
    contains = [r for r in doc["relationships"] if r["relationshipType"] == "CONTAINS"]
    assert len(contains) == 2 + 2 + 2  # product->images, app->2 components, mcuboot->2 components


def test_cyclonedx_structure():
    doc = model.to_cyclonedx(sample_product(), "2026-12-19T10:00:00Z")
    assert doc["specVersion"] == "1.6"
    assert doc["metadata"]["component"]["type"] == "firmware"
    kernel = next(c for c in doc["components"] if c["name"] == "zephyr")
    assert kernel["type"] == "operating-system"
    assert kernel["licenses"] == [{"expression": "Apache-2.0 AND BSD-3-Clause"}]
    assert kernel["externalReferences"] == [{"type": "vcs", "url": "https://github.com/zephyrproject-rtos/zephyr.git"}]
    props = {p["name"]: p["value"] for p in kernel["properties"]}
    assert props["cradlemark:images"] == "app,mcuboot"
    deps = {d["ref"]: d["dependsOn"] for d in doc["dependencies"]}
    assert deps["product"] == ["image:app", "image:mcuboot"]
    assert set(deps["image:mcuboot"]) == {"component:zephyr", "component:module:mcuboot"}


def test_documents_validate_against_the_specifications(tmp_path):
    spdx_tools = pytest.importorskip("spdx_tools.spdx.parser.parse_anything")
    validator = pytest.importorskip("spdx_tools.spdx.validation.document_validator")
    cdx_validation = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion

    product = sample_product()
    spdx_path = tmp_path / "p.spdx.json"
    model.write_json(model.to_spdx(product), str(spdx_path))
    assert validator.validate_full_spdx_document(spdx_tools.parse_file(str(spdx_path))) == []
    cdx = json.dumps(model.to_cyclonedx(product))
    assert cdx_validation.JsonStrictValidator(SchemaVersion.V1_6).validate_str(cdx) is None


def test_license_refs_are_declared_so_the_spdx_document_validates(tmp_path):
    # nRF Connect SDK code is under LicenseRef-Nordic-5-Clause, outside the SPDX list.
    spdx_tools = pytest.importorskip("spdx_tools.spdx.parser.parse_anything")
    validator = pytest.importorskip("spdx_tools.spdx.validation.document_validator")
    product = sample_product()
    stored = product.add_component(
        Component(key="module:nrfxlib", name="nrfxlib", version="0269b8df",
                  license="Apache-2.0 AND LicenseRef-Nordic-5-Clause"), "app")
    product.images[0].components.append(stored.key)
    document = model.to_spdx(product)
    assert [e["licenseId"] for e in document["hasExtractedLicensingInfos"]] == ["LicenseRef-Nordic-5-Clause"]
    spdx_path = tmp_path / "p.spdx.json"
    model.write_json(document, str(spdx_path))
    assert validator.validate_full_spdx_document(spdx_tools.parse_file(str(spdx_path))) == []


def test_no_extracted_licenses_without_license_refs():
    assert "hasExtractedLicensingInfos" not in model.to_spdx(sample_product())

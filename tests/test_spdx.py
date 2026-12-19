import glob

from conftest import fixture

from cradlemark.spdx import load_cyclonedx_file, load_spdx_file, parse_tag_value


def test_tag_value_packages_identifiers_and_files():
    doc = load_spdx_file(fixture("zephyr-main", "zephyr.spdx"))
    assert doc.spdx_version == "SPDX-2.3"
    zephyr = next(p for p in doc.packages if p.name == "zephyr-sources")
    assert zephyr.version == "4.5.99"
    assert zephyr.supplier == "Organization: The Zephyr Project"
    assert zephyr.cpes == ["cpe:2.3:o:zephyrproject:zephyr:4.5.99:-:*:*:*:*:*:*"]
    assert zephyr.purls[0].startswith("pkg:github/zephyrproject-rtos/zephyr@")
    assert len(zephyr.file_ids) > 10
    littlefs = next(p for p in doc.packages if p.name == "littlefs-sources")
    assert littlefs.file_ids, "littlefs contributed files to this build"
    mbedtls = next(p for p in doc.packages if p.name == "mbedtls-sources")
    assert mbedtls.file_ids == [], "mbedtls is in the workspace but unused"


def test_tag_value_curated_module_references():
    doc = load_spdx_file(fixture("zephyr-main", "modules-deps.spdx"))
    mbedtls = next(p for p in doc.packages if p.name == "mbedtls-deps")
    assert mbedtls.version == "4.1.2"
    assert "cpe:2.3:a:trustedfirmware:mbed_tls:4.1.2:*:*:*:*:*:*:*" in mbedtls.cpes
    assert "pkg:github/Mbed-TLS/mbedtls@v4.1.2" in mbedtls.purls


def test_tag_value_multiline_text_and_relationships():
    text = """SPDXVersion: SPDX-2.2
DocumentName: demo
Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-a

PackageName: a
SPDXID: SPDXRef-a
PackageComment: <text>first line
second line: with a colon
</text>
PackageVersion: 1.0
ExternalRef: SECURITY cpe23Type cpe:2.3:a:x:a:1.0:*:*:*:*:*:*:*

FileName: ./a.c
SPDXID: SPDXRef-File-a.c
FileComment: <text>PackageVersion: not a package field</text>
"""
    doc = parse_tag_value(text)
    package = doc.packages[0]
    assert package.comment == "first line\nsecond line: with a colon"
    assert package.version == "1.0"
    assert package.file_ids == ["SPDXRef-File-a.c"]
    assert doc.described == ["SPDXRef-a"]


def test_zephyr_37_documents_lack_identifiers():
    docs = [load_spdx_file(p) for p in sorted(glob.glob(fixture("zephyr-3.7", "*.spdx")))]
    zephyr = next(p for d in docs for p in d.packages if p.name == "zephyr-sources")
    assert len(zephyr.version) == 40  # a commit, not a release
    assert not zephyr.cpes and not zephyr.purls and not zephyr.supplier


def test_esp_idf_json_documents():
    spdx = load_spdx_file(fixture("esp-idf", "esp-idf-sbom.spdx.json"))
    assert spdx.described
    names = {p.name for p in spdx.packages}
    assert {"esp-idf", "freertos"} <= names
    cdx = load_cyclonedx_file(fixture("esp-idf", "esp-idf-sbom.cdx.json"))
    assert cdx.spec_version == "1.6"
    assert cdx.root is not None and cdx.root.name == "project-hello_world"
    freertos = next(c for c in cdx.components if c.name == "freertos")
    assert freertos.cpes == ["cpe:2.3:o:amazon:freertos:10.5.1:*:*:*:*:*:*:*"]
    assert any(s.vuln_id == "CVE-2024-28115" and s.state == "not_affected" for s in cdx.statements)

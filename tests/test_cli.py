import json

import pytest

from cradlemark import cli, util


def test_detect_toolchain(tmp_path):
    (tmp_path / "idf").mkdir()
    (tmp_path / "idf" / "project_description.json").write_text("{}")
    (tmp_path / "zephyr" / "zephyr").mkdir(parents=True)
    (tmp_path / "zephyr" / "zephyr" / ".config").write_text("CONFIG_BUILD_OUTPUT_META=y\n")
    (tmp_path / "other").mkdir()
    assert cli.detect_toolchain(str(tmp_path / "idf"), "auto") == "esp-idf"
    assert cli.detect_toolchain(str(tmp_path / "zephyr"), "auto") == "zephyr"
    with pytest.raises(util.ActionError):
        cli.detect_toolchain(str(tmp_path / "other"), "auto")
    with pytest.raises(util.ActionError):
        cli.detect_toolchain(str(tmp_path / "missing"), "auto")


def test_strip_v():
    assert cli.strip_v("v2.4.1") == "2.4.1"
    assert cli.strip_v("version-2") == "version-2"


def _state(tmp_path, monkeypatch, scan_state):
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"scan": scan_state, "files": {}}))
    monkeypatch.setenv("CRADLEMARK_STATE", str(path))


def test_gate_fails_on_threshold(tmp_path, monkeypatch):
    from cradlemark import scan

    findings = [scan.Finding("CVE-2099-1", "High", "freertos", "10.5.1").__dict__]
    _state(tmp_path, monkeypatch, {"ran": True, "findings": findings})
    monkeypatch.setenv("INPUT_FAIL_ON", "high")
    with pytest.raises(util.ActionError) as error:
        cli.command_gate()
    assert "CVE-2099-1" in error.value.message
    monkeypatch.setenv("INPUT_FAIL_ON", "critical")
    cli.command_gate()


def test_gate_fails_when_check_did_not_run(tmp_path, monkeypatch):
    _state(tmp_path, monkeypatch, {"ran": False, "error": "no network"})
    monkeypatch.setenv("INPUT_FAIL_ON", "critical")
    with pytest.raises(util.ActionError):
        cli.command_gate()


def test_outputs_and_summary_written(tmp_path, monkeypatch):
    from cradlemark import summary

    state = {
        "toolchain": "zephyr",
        "toolchain_label": "Zephyr",
        "slug": "fw-2.4.1",
        "output_dir": str(tmp_path),
        "notes": ["Check this."],
        "files": {"spdx": "a.spdx.json", "cdx": "a.cdx.json", "spdx_name": "a.spdx.json", "cdx_name": "a.cdx.json"},
        "product": {
            "name": "fw", "version": "2.4.1", "toolchain_version": "3.7.2", "excluded": ["mbedtls"],
            "images": [{"name": "app", "default": True, "files": [{"name": "zephyr.bin", "sha256": "ab" * 32, "size": 1}]}],
            "files": [],
            "components": [{"name": "zephyr", "version": "3.7.2", "supplier": "The Zephyr Project",
                            "identifiers": "CPE, purl", "enriched": ["CPE"]}],
        },
        "scan": {"ran": True, "counts": {"critical": 1}, "findings": [
            {"vuln_id": "CVE-2099-1", "severity": "Critical", "package": "zephyr", "version": "3.7.2",
             "fixed_in": ["3.7.3"], "url": "https://nvd.nist.gov/vuln/detail/CVE-2099-1", "known_exploited": True}
        ], "grype_version": "0.124.0", "db_built": "2026-12-18T04:12:33Z"},
    }
    text = summary.render(state)
    assert "## SBOM for fw 2.4.1" in text
    assert "1 unused module left out: mbedtls" in text
    assert "known exploited" in text and "3.7.3" in text
    assert "- Check this." in text
    output = tmp_path / "out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    cli.write_outputs(state)
    values = dict(line.split("=", 1) for line in output.read_text().splitlines())
    assert values["critical-count"] == "1"
    assert values["component-count"] == "1"
    assert values["artifact-name"] == "sbom-fw-2.4.1"


def test_output_dir_is_cleared_of_own_files_only(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path))
    out = tmp_path / "sbom"
    (out / "raw" / "app").mkdir(parents=True)
    (out / "old-1.0.spdx.json").write_text("{}")
    (out / "notes.txt").write_text("mine")
    cli.prepare_output_dir(str(out), str(tmp_path / "build"))
    assert sorted(p.name for p in out.iterdir()) == ["notes.txt"]
    with pytest.raises(util.ActionError):
        cli.prepare_output_dir(str(tmp_path), str(tmp_path / "build"))
    with pytest.raises(util.ActionError):
        cli.prepare_output_dir(str(tmp_path / "fw"), str(tmp_path / "fw" / "build"))

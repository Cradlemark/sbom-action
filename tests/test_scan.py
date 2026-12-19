import pytest
from conftest import fixture

from cradlemark import scan, util
from cradlemark.spdx import load_cyclonedx_file


def findings():
    return scan.load_report(fixture("grype-esp-idf.json"))


def test_report_is_parsed_and_sorted_by_severity():
    result = findings()
    assert [f.vuln_id for f in result] == ["CVE-2099-1001", "CVE-2024-28115", "CVE-2099-1002"]
    critical = result[0]
    assert critical.known_exploited and critical.epss == 0.41
    assert critical.fixed_in == ["6.3.1"]
    assert result[2].aliases == ["GHSA-xxxx-yyyy-zzzz"]


def test_supplier_statements_mark_matches_not_affected():
    result = findings()
    doc = load_cyclonedx_file(fixture("esp-idf", "esp-idf-sbom.cdx.json"))
    refs = {c.bom_ref: {"name": c.name, "purl": c.purl} for c in doc.components}
    assert scan.apply_statements(result, doc.statements, refs) == 1
    marked = next(f for f in result if f.vuln_id == "CVE-2024-28115")
    assert marked.suppressed_by.startswith("supplier statement")
    assert scan.counts(result)["high"] == 0
    assert scan.counts(result)["critical"] == 1


def test_statement_for_another_component_does_not_apply():
    result = findings()
    doc = load_cyclonedx_file(fixture("esp-idf", "esp-idf-sbom.cdx.json"))
    for statement in doc.statements:
        statement.refs = ["FRAMEWORK-esp-idf"]
    refs = {c.bom_ref: {"name": c.name, "purl": c.purl} for c in doc.components}
    assert scan.apply_statements(result, doc.statements, refs) == 0


def test_blocking_thresholds():
    result = findings()
    assert [f.vuln_id for f in scan.blocking(result, "critical")] == ["CVE-2099-1001"]
    assert len(scan.blocking(result, "medium")) == 3
    assert scan.blocking(result, "") == []
    with pytest.raises(util.ActionError):
        scan.threshold_index("severe")

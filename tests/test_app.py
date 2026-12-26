"""Sending to the Cradlemark app, against a local stand-in for it and for GitHub's token service."""

import base64
import gzip
import hashlib
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest
from conftest import ROOT, fixture

from cradlemark import app, cli, model

SBOM = b'{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}'


class FakeServer(BaseHTTPRequestHandler):
    calls = []
    replies = {}
    audiences = []

    def log_message(self, *args):
        pass

    def _send(self, status, payload):
        self.send_response(status)
        self.end_headers()
        self.wfile.write(payload if isinstance(payload, bytes) else json.dumps(payload).encode())

    def _answer(self, body=None):
        url = urlsplit(self.path)
        if url.path == "/token":
            assert self.headers["Authorization"] == "Bearer request-token"
            self.audiences.extend(parse_qs(url.query)["audience"])
            return self._send(200, {"value": "identity"})
        assert self.headers["Authorization"] == "Bearer identity"
        self.calls.append((self.command, url.path, body))
        status, payload = self.replies.get((self.command, url.path), (404, {"error": "Nothing here.", "hint": ""}))
        self._send(status, payload)

    def do_GET(self):
        self._answer()

    def do_POST(self):
        self._answer(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))


@pytest.fixture
def server(tmp_path, monkeypatch):
    FakeServer.calls, FakeServer.replies, FakeServer.audiences = [], {}, []
    httpd = HTTPServer(("127.0.0.1", 0), FakeServer)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_port}"
    # On GitHub, messages go to stdout as workflow commands; the tests read stderr.
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setenv("CRADLEMARK_APP_URL", url)
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", f"{url}/token?api-version=2.0")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")
    monkeypatch.setenv("INPUT_CRADLEMARK_PRODUCT", "prd_1")
    monkeypatch.setenv("CRADLEMARK_STATE", str(tmp_path / "state.json"))
    monkeypatch.setenv("CRADLEMARK_GRYPE", os.path.join(ROOT, "tests", "fake_grype.py"))
    monkeypatch.setenv("FAKE_GRYPE_REPORT", fixture("grype-esp-idf.json"))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    yield url
    httpd.shutdown()
    httpd.server_close()


def save_state(tmp_path, **changes):
    product = model.Product(name="plug", version="1.2.0", supplier="Acme", toolchain="Zephyr")
    product.components["mbedtls"] = model.Component(
        key="mbedtls", name="mbedtls", version="3.6.2", kind="library",
        cpes=["cpe:2.3:a:x:mbed_tls:3.6.2"], purls=["pkg:github/x/mbedtls@abc"]
    )
    cdx = tmp_path / "plug-1.2.0.cdx.json"
    cdx.write_bytes(SBOM)
    state = {
        "tag": "v1.2.0",
        "toolchain_label": "Zephyr",
        "product": cli.product_state(product),
        "files": {"spdx": "", "cdx": str(cdx)},
        "scan": {"ran": False, "error": "no database"},
        **changes,
    }
    (tmp_path / "state.json").write_text(json.dumps(state))


UPLOAD = ("POST", "/api/v1/products/prd_1/releases")
TWO = {"product": "Plug", "releases": [{"id": "rel_1", "version": "1.0"}, {"id": "rel_2", "version": "1.1"}]}
LIST = ("GET", "/api/v1/products/prd_1/releases")


def test_upload_sends_the_release(server, tmp_path):
    save_state(tmp_path)
    FakeServer.replies[UPLOAD] = (201, {"id": "rel_1", "url": "https://app/r/1", "new": 0})
    assert cli.main(["upload"]) == 0
    [(_, _, body)] = FakeServer.calls
    assert FakeServer.audiences == [server]
    assert (body["version"], body["tag"], body["toolchain"]) == ("1.2.0", "v1.2.0", "Zephyr")
    [component] = body["components"]
    assert component["identifiers"] == "cpe:2.3:a:x:mbed_tls:3.6.2\npkg:github/x/mbedtls@abc"
    [sbom] = body["sboms"]
    assert gzip.decompress(base64.b64decode(sbom["gzip"])) == SBOM
    assert sbom["sha256"] == hashlib.sha256(SBOM).hexdigest()
    assert (sbom["format"], sbom["name"]) == ("cyclonedx", "plug-1.2.0.cdx.json")
    assert body["scan"]["error"] == "no database"
    assert "cradlemark-release=https://app/r/1" in (tmp_path / "output").read_text()
    assert "https://app/r/1" in (tmp_path / "summary.md").read_text()


def test_upload_without_a_scan(server, tmp_path):
    save_state(tmp_path, scan={"skipped": True})
    FakeServer.replies[UPLOAD] = (201, {"id": "rel_1", "url": "u", "new": 0})
    assert cli.main(["upload"]) == 0
    assert FakeServer.calls[0][2]["scan"] is None


def test_nothing_is_sent_without_a_product_or_a_tag(server, tmp_path, monkeypatch):
    save_state(tmp_path, tag="")
    assert cli.main(["upload"]) == 0
    save_state(tmp_path)
    monkeypatch.setenv("INPUT_CRADLEMARK_PRODUCT", "")
    assert cli.main(["upload"]) == 0
    assert FakeServer.calls == [] and FakeServer.audiences == []


def test_missing_permission_names_the_line_to_add(server, tmp_path, monkeypatch, capsys):
    save_state(tmp_path)
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL")
    assert cli.main(["upload"]) == 1
    assert "id-token: write" in capsys.readouterr().err


@pytest.mark.parametrize(
    "reply,expected",
    [((404, {"error": "No product.", "hint": "See Connect."}), "See Connect."), ((502, b"<html>"), "HTTP 502")],
)
def test_refusals_are_shown(server, tmp_path, capsys, reply, expected):
    save_state(tmp_path)
    FakeServer.replies[UPLOAD] = reply
    assert cli.main(["upload"]) == 1
    assert expected in capsys.readouterr().err


def test_check_scans_each_release(server, capsys):
    FakeServer.replies[LIST] = (200, TWO)
    for release in ("rel_1", "rel_2"):
        FakeServer.replies["GET", f"/api/v1/releases/{release}/sbom"] = (200, SBOM)
        FakeServer.replies["POST", f"/api/v1/releases/{release}/checks"] = (201, {"new": 1})
    assert cli.main(["check"]) == 0
    posts = [(path, body) for method, path, body in FakeServer.calls if method == "POST"]
    assert [path for path, _ in posts] == ["/api/v1/releases/rel_1/checks", "/api/v1/releases/rel_2/checks"]
    findings = posts[0][1]["findings"]
    assert findings[0] == {
        "vuln_id": "CVE-2099-1001", "severity": "Critical", "package": "esp-idf", "version": "6.3.0", "fixed_in": "6.3.1",
        "url": "https://nvd.nist.gov/vuln/detail/CVE-2099-1001", "exploited": True, "epss": 0.41, "supplier_note": "",
        "description": "A crafted frame can crash the device.",
    }


def test_long_descriptions_are_cut_at_a_word():
    short = app.shorten("word " * 200, 600)
    assert len(short) <= 600 and short.endswith("word\u2026")
    assert app.shorten("short", 600) == "short"


def test_check_applies_supplier_statements(server):
    sbom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"type": "firmware", "bom-ref": "root", "name": "esp-idf", "version": "6.3.0"}},
        "components": [],
        "vulnerabilities": [{"id": "CVE-2099-1001", "analysis": {"state": "not_affected"}, "affects": [{"ref": "root"}]}],
    }
    FakeServer.replies[LIST] = (200, {"product": "Plug", "releases": [{"id": "rel_1", "version": "1.0"}]})
    FakeServer.replies["GET", "/api/v1/releases/rel_1/sbom"] = (200, sbom)
    FakeServer.replies["POST", "/api/v1/releases/rel_1/checks"] = (201, {"new": 0})
    assert cli.main(["check"]) == 0
    notes = {f["vuln_id"]: f["supplier_note"] for f in FakeServer.calls[-1][2]["findings"]}
    assert notes.pop("CVE-2099-1001") == "supplier statement: not affected"
    assert set(notes.values()) == {""}


def test_check_accepts_an_spdx_sbom(server):
    FakeServer.replies[LIST] = (200, {"product": "Plug", "releases": [{"id": "rel_1", "version": "1.0"}]})
    FakeServer.replies["GET", "/api/v1/releases/rel_1/sbom"] = (200, {"spdxVersion": "SPDX-2.3", "packages": []})
    FakeServer.replies["POST", "/api/v1/releases/rel_1/checks"] = (201, {"new": 0})
    assert cli.main(["check"]) == 0


def test_failed_check_is_reported_and_the_others_still_run(server, capsys):
    FakeServer.replies[LIST] = (200, TWO)
    # rel_1 has no SBOM to download
    FakeServer.replies["GET", "/api/v1/releases/rel_2/sbom"] = (200, SBOM)
    for release in ("rel_1", "rel_2"):
        FakeServer.replies["POST", f"/api/v1/releases/{release}/checks"] = (201, {"new": 0})
    assert cli.main(["check"]) == 1
    posts = [body for method, _, body in FakeServer.calls if method == "POST"]
    assert posts[0]["error"] == "Nothing here." and posts[1]["error"] == ""
    assert "1.0: Nothing here." in capsys.readouterr().err

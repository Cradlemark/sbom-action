"""Release upload against a local stand-in for the GitHub API."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from cradlemark import release, util


class FakeGitHub(BaseHTTPRequestHandler):
    releases = {}
    assets = {}
    calls = []

    def log_message(self, *args):
        pass

    def _send(self, status, payload=None):
        body = json.dumps(payload if payload is not None else {}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.calls.append(("GET", self.path))
        if self.path.startswith("/repos/acme/fw/releases/tags/"):
            tag = self.path.rsplit("/", 1)[1]
            if tag in self.releases:
                return self._send(200, self.releases[tag])
            return self._send(404, {"message": "Not Found"})
        if self.path.startswith("/repos/acme/fw/releases/1/assets"):
            return self._send(200, [{"name": n, "id": i} for n, i in self.assets.items()])
        self._send(404)

    def do_DELETE(self):
        self.calls.append(("DELETE", self.path))
        self._send(204)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.calls.append(("POST", self.path))
        assert self.headers["Authorization"] == "Bearer t0ken"
        self._send(201, {"id": 99})


@pytest.fixture
def github(monkeypatch, tmp_path):
    server = HTTPServer(("127.0.0.1", 0), FakeGitHub)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    FakeGitHub.releases = {"v2.4.1": {"id": 1, "upload_url": base + "/upload/repos/acme/fw/releases/1/assets{?name,label}"}}
    FakeGitHub.assets = {"fw-2.4.1.spdx.json": 7}
    FakeGitHub.calls = []
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"repository": {"private": True}}))
    monkeypatch.setenv("GITHUB_API_URL", base)
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/fw")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_REF_TYPE", "tag")
    monkeypatch.setenv("GITHUB_REF_NAME", "v2.4.1")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    files = []
    for name in ("fw-2.4.1.spdx.json", "fw-2.4.1.cdx.json"):
        path = tmp_path / name
        path.write_text("{}")
        files.append(str(path))
    yield files, event
    server.shutdown()


def test_attaches_and_replaces_existing_assets(github):
    files, _ = github
    assert release.attach(files, "auto", "t0ken") == ["fw-2.4.1.spdx.json", "fw-2.4.1.cdx.json"]
    methods = [c[0] for c in FakeGitHub.calls]
    assert methods.count("POST") == 2
    assert ("DELETE", "/repos/acme/fw/releases/assets/7") in FakeGitHub.calls
    assert any(c[1].startswith("/upload/repos/acme/fw/releases/1/assets?name=fw-2.4.1.cdx.json") for c in FakeGitHub.calls)


def test_public_repository_is_not_published_by_default(github):
    files, event = github
    event.write_text(json.dumps({"repository": {"private": False}}))
    assert release.attach(files, "auto", "t0ken") == []
    assert FakeGitHub.calls == []
    assert len(release.attach(files, "true", "t0ken")) == 2


def test_missing_release_is_a_notice_in_auto_mode(github, monkeypatch):
    files, _ = github
    monkeypatch.setenv("GITHUB_REF_NAME", "v9.9.9")
    assert release.attach(files, "auto", "t0ken") == []
    with pytest.raises(util.ActionError):
        release.attach(files, "true", "t0ken")


def test_not_a_tag(github, monkeypatch):
    files, _ = github
    monkeypatch.setenv("GITHUB_REF_TYPE", "branch")
    assert release.attach(files, "auto", "t0ken") == []
    assert release.attach(files, "false", "t0ken") == []

"""Attach the SBOM files to the GitHub release for this tag.

Uses the GitHub REST API directly (urllib), because the GitHub CLI is often
missing from the ESP-IDF and Zephyr build containers.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import List, Optional, Tuple

from . import util


def _api(token: str, method: str, url: str, body: Optional[bytes] = None, content_type: str = "") -> Tuple[int, dict]:
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "cradlemark-sbom-action",
    }
    if content_type:
        headers["Content-Type"] = content_type
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            raw = response.read()
            return response.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            payload = json.loads(raw) if raw else {}
        except ValueError:
            payload = {"message": raw.decode("utf-8", "replace")[:500]}
        return exc.code, payload


def load_event() -> dict:
    path = os.environ.get("GITHUB_EVENT_PATH", "")
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def release_tag(event: dict) -> str:
    if os.environ.get("GITHUB_EVENT_NAME") == "release":
        return ((event.get("release") or {}).get("tag_name")) or ""
    if os.environ.get("GITHUB_REF_TYPE") == "tag":
        return os.environ.get("GITHUB_REF_NAME", "")
    return ""


def repository_is_public(event: dict) -> Optional[bool]:
    repo = event.get("repository") or {}
    if "private" in repo:
        return not repo["private"]
    visibility = repo.get("visibility")
    if visibility:
        return visibility == "public"
    return None


def attach(files: List[str], mode: str, token: str) -> List[str]:
    """Upload files to the release; return the asset names uploaded."""
    mode = (mode or "auto").lower()
    if mode not in ("auto", "true", "false"):
        raise util.ActionError(f'attach-to-release must be auto, true or false (got "{mode}").')
    if mode == "false":
        return []
    event = load_event()
    tag = release_tag(event)
    if not tag:
        if mode == "true":
            util.warning("attach-to-release is true, but this run is not for a tag or release; nothing attached.")
        return []
    if mode == "auto" and repository_is_public(event):
        util.notice(
            "This repository is public, so release assets would be public. The SBOM was not attached to the "
            "release. Set attach-to-release: true to publish it."
        )
        return []
    if not token:
        raise util.ActionError("No GitHub token to attach the SBOM to the release.", hint="Pass github-token.")

    api = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    release = (event.get("release") or {}) if os.environ.get("GITHUB_EVENT_NAME") == "release" else {}
    if not release.get("id"):
        status, release = _api(token, "GET", f"{api}/repos/{repo}/releases/tags/{urllib.parse.quote(tag)}")
        if status == 404:
            message = (
                f"There is no GitHub release for {tag} yet, so the SBOM was not attached. Run this action after "
                "the step that creates the release, or pass the spdx-file and cyclonedx-file outputs to it."
            )
            if mode == "true":
                raise util.ActionError(message)
            util.notice(message)
            return []
        if status != 200:
            raise util.ActionError(f"Could not read the release for {tag}: HTTP {status} {release.get('message', '')}")

    status, assets = _api(token, "GET", f"{api}/repos/{repo}/releases/{release['id']}/assets?per_page=100")
    existing = {a.get("name"): a.get("id") for a in (assets if isinstance(assets, list) else [])}
    upload_base = (release.get("upload_url") or "").split("{", 1)[0]
    uploaded = []
    for path in files:
        name = os.path.basename(path)
        if name in existing:
            _api(token, "DELETE", f"{api}/repos/{repo}/releases/assets/{existing[name]}")
        with open(path, "rb") as handle:
            body = handle.read()
        url = f"{upload_base}?name={urllib.parse.quote(name)}"
        status, payload = _api(token, "POST", url, body=body, content_type="application/json")
        if status not in (200, 201):
            if status == 403:
                raise util.ActionError(
                    f"GitHub refused to attach {name} to the release (HTTP 403).",
                    hint="Give the job permission to write releases: permissions: contents: write",
                )
            raise util.ActionError(f"Could not attach {name}: HTTP {status} {payload.get('message', '')}")
        uploaded.append(name)
    util.info(f"Attached to release {tag}: " + ", ".join(uploaded))
    return uploaded

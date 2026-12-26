"""Send release records to the Cradlemark app, and run its daily check.

`upload` runs after the `run` step of a release build. `check` is the whole job
of the daily workflow (check/action.yml). Nothing is sent unless the workflow
sets the cradlemark-product input.

GitHub gives the job a short-lived token that names the repository
(permissions: id-token: write), so there is no Cradlemark secret to store.
"""

from __future__ import annotations

import base64
import gzip
import json
import os
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

from . import cli, scan, util
from .spdx import load_cyclonedx_file

DEFAULT_URL = "https://app.cradlemark.com"


def app_url() -> str:
    return (os.environ.get("CRADLEMARK_APP_URL") or DEFAULT_URL).rstrip("/")


def product_id() -> str:
    return util.get_input("cradlemark-product", "")


def _open(request: urllib.request.Request) -> Tuple[int, bytes]:
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise util.ActionError(f"Could not reach {urllib.parse.urlsplit(request.full_url).netloc}: {reason}") from exc


def identity_token() -> str:
    """A token from GitHub that proves which repository this job runs for."""
    url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")
    bearer = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    if not url or not bearer:
        raise util.ActionError(
            "This job can't prove to Cradlemark which repository it runs for.",
            hint="Add to the job: permissions: id-token: write",
        )
    request = urllib.request.Request(
        f"{url}&audience={urllib.parse.quote(app_url(), safe='')}", headers={"Authorization": f"Bearer {bearer}"}
    )
    status, body = _open(request)
    if status != 200:
        raise util.ActionError(f"GitHub did not issue an identity token (HTTP {status}).")
    return json.loads(body)["value"]


def call(method: str, path: str, body: Optional[dict] = None) -> bytes:
    # A new token for each call: they expire after a few minutes.
    headers = {"Authorization": f"Bearer {identity_token()}", "User-Agent": "cradlemark-sbom-action"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    status, reply = _open(urllib.request.Request(f"{app_url()}/api/v1{path}", data=data, headers=headers, method=method))
    if status in (200, 201):
        return reply
    try:
        problem = json.loads(reply)
        message, hint = str(problem["error"]), str(problem.get("hint") or "")
    except (ValueError, KeyError, TypeError):
        message, hint = f"Cradlemark answered with HTTP {status}.", ""
    raise util.ActionError(message, hint=hint)


# --------------------------------------------------------------------------
# What is sent
# --------------------------------------------------------------------------

def shorten(text: str, limit: int) -> str:
    """Cut at a word, with an ellipsis."""
    return text if len(text) <= limit else text[: limit - 1].rsplit(" ", 1)[0] + "\u2026"


def finding_payload(finding: scan.Finding) -> Dict[str, object]:
    return {
        "vuln_id": finding.vuln_id,
        "severity": finding.severity,
        "package": finding.package,
        "version": finding.version,
        "fixed_in": ", ".join(finding.fixed_in)[:200],
        "url": finding.url[:500],
        "exploited": finding.known_exploited,
        "epss": finding.epss,
        "supplier_note": finding.suppressed_by[:300],
        "description": shorten(finding.description, 600),
    }


def scan_payload(findings: List[scan.Finding], grype_version: str, db_built: str) -> Dict[str, object]:
    return {
        "scanner": f"grype {grype_version}".strip(),
        "database_built": db_built,
        "error": "",
        "findings": [finding_payload(f) for f in findings],
    }


def sbom_payload(path: str, sbom_format: str) -> Dict[str, object]:
    with open(path, "rb") as handle:
        content = handle.read()
    return {
        "format": sbom_format,
        "name": os.path.basename(path),
        "sha256": util.sha256_file(path),
        "gzip": base64.b64encode(gzip.compress(content, 9)).decode("ascii"),
    }


def release_payload(state: dict) -> Dict[str, object]:
    product = state["product"]
    files = state["files"]
    result = state.get("scan") or {}
    checked: Optional[Dict[str, object]] = None
    if result.get("ran"):
        findings = [scan.Finding(**f) for f in result.get("findings") or []]
        checked = scan_payload(findings, result.get("grype_version", ""), result.get("db_built", ""))
    elif not result.get("skipped"):
        checked = {"scanner": "grype", "error": result.get("error") or "The check did not run.", "findings": []}
    return {
        "version": product["version"],
        "tag": state.get("tag", ""),
        "toolchain": f"{state['toolchain_label']} {product.get('toolchain_version') or ''}".strip(),
        "components": [
            {
                "name": c["name"],
                "version": c["version"] or "",
                "supplier": c["supplier"] or "",
                "identifiers": "\n".join(c.get("cpes_and_purls") or [])[:2000],
            }
            for c in product["components"]
        ],
        "sboms": [sbom_payload(files[key], name) for key, name in (("spdx", "spdx"), ("cdx", "cyclonedx")) if files.get(key)],
        "scan": checked,
    }


# --------------------------------------------------------------------------
# upload: after the run step of a release build
# --------------------------------------------------------------------------

def command_upload() -> None:
    product = product_id()
    if not product:
        return
    state = cli.load_state()
    if not state.get("tag"):
        util.notice("This run is not for a tag or release, so nothing was sent to Cradlemark.")
        return
    reply = json.loads(call("POST", f"/products/{urllib.parse.quote(product)}/releases", release_payload(state)))
    util.info(f"Release {state['product']['version']} recorded in Cradlemark: {reply['url']}")
    util.append_summary(f"[Release {state['product']['version']} in Cradlemark]({reply['url']})")
    util.set_output("cradlemark-release", reply["url"])


# --------------------------------------------------------------------------
# check: the daily workflow
# --------------------------------------------------------------------------

def check_release(grype: str, sbom_path: str, report_path: str) -> Dict[str, object]:
    scan.run_grype(grype, sbom_path, report_path)
    with open(report_path, "r", encoding="utf-8") as handle:
        report = json.load(handle)
    findings = scan.parse_report(report)
    # Suppliers such as Espressif put their own assessments in the CycloneDX file.
    try:
        document = load_cyclonedx_file(sbom_path)
    except (ValueError, KeyError, util.ActionError):
        document = None
    if document is not None:
        refs = {c.bom_ref: {"name": c.name, "purl": c.purl} for c in document.components}
        if document.root is not None:
            refs[document.root.bom_ref] = {"name": document.root.name, "purl": document.root.purl}
        scan.apply_statements(findings, document.statements, refs)
    descriptor = report.get("descriptor") or {}
    status = ((descriptor.get("db") or {}).get("status")) or {}
    return scan_payload(findings, descriptor.get("version", ""), status.get("built", ""))


def command_check() -> None:
    product = product_id()
    if not product:
        raise util.ActionError("cradlemark-product is missing.", hint="Copy the workflow from the Connect page in Cradlemark.")
    found = json.loads(call("GET", f"/products/{urllib.parse.quote(product)}/releases"))
    releases = found["releases"]
    if not releases:
        util.notice(f"{found['product']} has no monitored release to check.")
        return
    cache_root = os.environ.get("RUNNER_TOOL_CACHE") or os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()
    grype = os.environ.get("CRADLEMARK_GRYPE") or scan.install_grype(util.get_input("grype-version", "0.124.0"), cache_root)

    failed: List[str] = []
    for release in releases:
        path = f"/releases/{urllib.parse.quote(release['id'])}"
        with util.group(f"{found['product']} {release['version']}"), tempfile.TemporaryDirectory() as folder:
            sbom_path = os.path.join(folder, "sbom.json")
            try:
                with open(sbom_path, "wb") as handle:
                    handle.write(call("GET", f"{path}/sbom"))
                result = check_release(grype, sbom_path, os.path.join(folder, "report.json"))
            except util.ActionError as exc:
                # Tell Cradlemark too, so the record shows a failed check, not silence.
                failed.append(f"{release['version']}: {exc.message}")
                call("POST", f"{path}/checks", {"scanner": "grype", "error": exc.message.splitlines()[0][:300], "findings": []})
                continue
            reply = json.loads(call("POST", f"{path}/checks", result))
            util.info(f"{len(result['findings'])} matched, {reply['new']} new to assess")
    if failed:
        raise util.ActionError("The check failed for " + "; ".join(failed))

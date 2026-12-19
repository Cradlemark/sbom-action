"""The job summary shown on the workflow run page."""

from __future__ import annotations

from typing import List

from .scan import SEVERITIES

MAX_FINDINGS = 30


def _cell(value: str) -> str:
    return (value or "").replace("|", "\\|").replace("\n", " ") or "–"


def _short(digest: str) -> str:
    return f"`{digest[:16]}…`" if digest else "–"


def render(state: dict) -> str:
    product = state["product"]
    files = state.get("files", {})
    scan = state.get("scan") or {}
    lines: List[str] = []

    lines.append(f"## SBOM for {product['name']} {product['version']}")
    lines.append("")
    lines.append("| | |")
    lines.append("|---|---|")
    toolchain = state["toolchain_label"]
    if product.get("toolchain_version"):
        toolchain += f" {product['toolchain_version']}"
    lines.append(f"| Toolchain | {_cell(toolchain)} |")
    images = ", ".join(
        f"{img['name']}" + (" (application)" if img.get("default") and len(product["images"]) > 1 else "")
        for img in product["images"]
    )
    lines.append(f"| Images | {_cell(images)} |")
    count = len(product["components"])
    excluded = product.get("excluded") or []
    component_text = f"{count}"
    if excluded:
        noun = "module" if len(excluded) == 1 else "modules"
        component_text += f" ({len(excluded)} unused {noun} left out: {', '.join(excluded)})"
    lines.append(f"| Components | {_cell(component_text)} |")
    produced = [f"`{name}`" for name in (files.get("spdx_name"), files.get("cdx_name")) if name]
    lines.append(f"| SBOM files | {', '.join(produced)} |")
    lines.append(f"| Vulnerability check | {_cell(_scan_line(scan))} |")
    lines.append("")

    firmware_rows = []
    for img in product["images"]:
        for item in img.get("files") or []:
            firmware_rows.append(f"| {_cell(img['name'])} | `{item['name']}` | `{item['sha256']}` |")
    for item in product.get("files") or []:
        firmware_rows.append(f"| product | `{item['name']}` | `{item['sha256']}` |")
    if firmware_rows:
        lines.append("### Firmware")
        lines.append("")
        lines.append("| Image | File | SHA-256 |")
        lines.append("|---|---|---|")
        lines.extend(firmware_rows)
        lines.append("")

    lines.append("### Components")
    lines.append("")
    lines.append("| Component | Version | Supplier | Identifiers |")
    lines.append("|---|---|---|---|")
    for row in product["components"]:
        added = " (added from build data)" if row.get("enriched") else ""
        lines.append(
            f"| {_cell(row['name'])} | {_cell(row['version'])} | {_cell(row['supplier'])} | "
            f"{_cell(row['identifiers'])}{added} |"
        )
    lines.append("")

    findings = scan.get("findings") or []
    open_findings = [f for f in findings if not f.get("suppressed_by")]
    suppressed = [f for f in findings if f.get("suppressed_by")]
    if scan.get("ran") and open_findings:
        lines.append("### Vulnerabilities found in this build")
        lines.append("")
        lines.append("| Severity | ID | Component | Version | Fixed in |")
        lines.append("|---|---|---|---|---|")
        for finding in open_findings[:MAX_FINDINGS]:
            vuln = finding["vuln_id"]
            if finding.get("url"):
                vuln = f"[{vuln}]({finding['url']})"
            if finding.get("known_exploited"):
                vuln += " · known exploited"
            fixed = ", ".join(finding.get("fixed_in") or []) or ("no fix yet" if finding.get("fix_state") == "not-fixed" else "–")
            lines.append(
                f"| {_cell(finding['severity'])} | {vuln} | {_cell(finding['package'])} | "
                f"{_cell(finding['version'])} | {_cell(fixed)} |"
            )
        if len(open_findings) > MAX_FINDINGS:
            lines.append("")
            lines.append(f"{len(open_findings) - MAX_FINDINGS} more in `{files.get('report_name', 'the report')}`.")
        lines.append("")
    if suppressed:
        noun = "match is" if len(suppressed) == 1 else "matches are"
        lines.append(
            f"{len(suppressed)} more {noun} marked not affected by a statement from the component's supplier "
            "(for example Espressif's CVE assessments); see the report file."
        )
        lines.append("")

    notes = state.get("notes") or []
    if notes:
        lines.append("### Check these")
        lines.append("")
        for note in notes:
            lines.append(f"- {note}")
        lines.append("")

    lines.append(
        "<sub>A vulnerability check at build time covers this build on this day. New vulnerabilities are published "
        "every day; [Cradlemark](https://cradlemark.com) re-checks every shipped release daily and keeps the "
        "decisions as evidence.</sub>"
    )
    lines.append("")
    return "\n".join(lines)


def _scan_line(scan: dict) -> str:
    if not scan:
        return "not run"
    if scan.get("skipped"):
        return "turned off"
    if scan.get("error"):
        return f"could not run: {scan['error']}"
    counts = scan.get("counts") or {}
    parts = [f"{counts[s]} {s}" for s in reversed(SEVERITIES) if counts.get(s)]
    text = ", ".join(parts) if parts else "no known vulnerabilities matched"
    meta = []
    if scan.get("grype_version"):
        meta.append(f"Grype {scan['grype_version']}")
    if scan.get("db_built"):
        meta.append(f"database built {scan['db_built'][:10]}")
    if meta:
        text += " · " + ", ".join(meta)
    return text

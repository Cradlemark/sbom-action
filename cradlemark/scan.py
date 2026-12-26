"""Build-time vulnerability check with Grype.

Grype matches the SBOM's CPEs and package URLs against its vulnerability database
(NVD, GitHub advisories and others). The result is a point-in-time check of this
build. It is not monitoring: a release that is clean today can be affected by a
vulnerability published next month.
"""

from __future__ import annotations

import json
import os
import platform
import stat
import tarfile
import tempfile
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import util
from .spdx import CdxStatement

SEVERITIES = ["unknown", "negligible", "low", "medium", "high", "critical"]
FAIL_ON_CHOICES = ["", "low", "medium", "high", "critical"]
RELEASE_URL = "https://github.com/anchore/grype/releases/download/v{version}/{name}"


@dataclass
class Finding:
    vuln_id: str
    severity: str
    package: str
    version: str
    fixed_in: List[str] = field(default_factory=list)
    fix_state: str = ""
    url: str = ""
    known_exploited: bool = False
    epss: Optional[float] = None
    aliases: List[str] = field(default_factory=list)
    purl: str = ""
    suppressed_by: str = ""
    description: str = ""

    @property
    def rank(self) -> int:
        try:
            return SEVERITIES.index(self.severity.lower())
        except ValueError:
            return 0


# --------------------------------------------------------------------------
# Installing Grype
# --------------------------------------------------------------------------

def _platform() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    if system not in ("linux", "darwin") or not arch:
        raise util.ActionError(f"The vulnerability check supports Linux and macOS runners, not {system}/{machine}.")
    return f"{system}_{arch}"


def _download(url: str, path: str) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "cradlemark-sbom-action"})
    with urllib.request.urlopen(request, timeout=120) as response, open(path, "wb") as handle:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            handle.write(chunk)


def install_grype(version: str, cache_root: str) -> str:
    """Download a pinned Grype release, verify its checksum, return the binary path."""
    version = version.lstrip("v")
    plat = _platform()
    target_dir = os.path.join(cache_root, "cradlemark-grype", version, plat)
    binary = os.path.join(target_dir, "grype")
    if os.path.isfile(binary) and os.access(binary, os.X_OK):
        return binary
    os.makedirs(target_dir, exist_ok=True)
    archive_name = f"grype_{version}_{plat}.tar.gz"
    checksums_name = f"grype_{version}_checksums.txt"
    with tempfile.TemporaryDirectory() as tmp:
        archive = os.path.join(tmp, archive_name)
        checksums = os.path.join(tmp, checksums_name)
        util.info(f"Downloading Grype {version} ({plat})")
        _download(RELEASE_URL.format(version=version, name=checksums_name), checksums)
        _download(RELEASE_URL.format(version=version, name=archive_name), archive)
        expected = ""
        for line in util.read_text(checksums).splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].lstrip("*") == archive_name:
                expected = parts[0].lower()
        if not expected:
            raise util.ActionError(f"No checksum for {archive_name} in the Grype {version} release.")
        actual = util.sha256_file(archive)
        if actual != expected:
            raise util.ActionError(f"Checksum mismatch for {archive_name}: expected {expected}, got {actual}.")
        with tarfile.open(archive, "r:gz") as tar:
            member = tar.getmember("grype")
            if not member.isfile():
                raise util.ActionError("The Grype archive does not contain the grype binary.")
            source = tar.extractfile(member)
            assert source is not None
            with open(binary, "wb") as handle:
                handle.write(source.read())
    os.chmod(binary, os.stat(binary).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return binary


# --------------------------------------------------------------------------
# Running Grype and reading its report
# --------------------------------------------------------------------------

def run_grype(binary: str, sbom_path: str, report_path: str) -> None:
    env = dict(os.environ)
    env.setdefault("GRYPE_CHECK_FOR_APP_UPDATE", "false")
    util.run([binary, "version"], env=env, check=False)
    result = util.run(
        [binary, f"sbom:{os.path.abspath(sbom_path)}", "--by-cve", "-o", "json", "--file", report_path],
        env=env,
        check=False,
        capture=True,
    )
    if result.stderr:
        util.info(result.stderr.strip()[-4000:])
    if result.returncode != 0 or not os.path.isfile(report_path):
        lines = [line.strip() for line in (result.stderr or "").splitlines() if line.strip()]
        reason = lines[-1] if lines else f"exit code {result.returncode}"
        raise util.ActionError(f"Grype failed: {reason}")


def parse_report(data: dict) -> List[Finding]:
    findings: Dict[tuple, Finding] = {}
    for match in data.get("matches") or []:
        vuln = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        fix = vuln.get("fix") or {}
        epss_values = [e.get("epss") for e in vuln.get("epss") or [] if isinstance(e.get("epss"), (int, float))]
        aliases = [r.get("id", "") for r in match.get("relatedVulnerabilities") or [] if r.get("id")]
        finding = Finding(
            vuln_id=vuln.get("id", ""),
            severity=(vuln.get("severity") or "Unknown"),
            package=artifact.get("name", ""),
            version=artifact.get("version", ""),
            fixed_in=list(fix.get("versions") or []),
            fix_state=fix.get("state", ""),
            url=(vuln.get("dataSource") or (vuln.get("urls") or [""])[0] or ""),
            known_exploited=bool(vuln.get("knownExploited")),
            epss=max(epss_values) if epss_values else None,
            aliases=[a for a in aliases if a != vuln.get("id")],
            purl=artifact.get("purl", ""),
            description=" ".join((vuln.get("description") or "").split()),
        )
        key = (finding.vuln_id, finding.package, finding.version)
        existing = findings.get(key)
        if existing is None or finding.rank > existing.rank:
            findings[key] = finding
    return sorted(findings.values(), key=lambda f: (-f.rank, not f.known_exploited, f.package, f.vuln_id))


def load_report(path: str) -> List[Finding]:
    with open(path, "r", encoding="utf-8") as handle:
        return parse_report(json.load(handle))


def apply_statements(findings: List[Finding], statements: List[CdxStatement], refs: Dict[str, dict]) -> int:
    """Mark findings the component supplier has already assessed as not affecting it.

    ``refs`` maps a CycloneDX bom-ref to {"name": ..., "purl": ...} so a statement
    about a component can be matched to Grype's match on the same component.
    Returns how many findings were marked.
    """
    marked = 0
    for statement in statements:
        if statement.state not in ("not_affected", "false_positive", "resolved"):
            continue
        targets = [refs.get(ref, {}) for ref in statement.refs]
        for finding in findings:
            ids = {finding.vuln_id, *finding.aliases}
            if statement.vuln_id not in ids or finding.suppressed_by:
                continue
            for target in targets:
                if (target.get("purl") and target["purl"] == finding.purl) or (
                    target.get("name") and target["name"] == finding.package
                ):
                    reason = statement.justification.replace("_", " ") or statement.state.replace("_", " ")
                    finding.suppressed_by = f"supplier statement: {reason}"
                    marked += 1
                    break
    return marked


def threshold_index(fail_on: str) -> int:
    fail_on = (fail_on or "").strip().lower()
    if fail_on in ("", "none", "off", "false"):
        return -1
    if fail_on not in SEVERITIES:
        raise util.ActionError(f'fail-on must be one of low, medium, high, critical (got "{fail_on}").')
    return SEVERITIES.index(fail_on)


def blocking(findings: List[Finding], fail_on: str) -> List[Finding]:
    index = threshold_index(fail_on)
    if index < 0:
        return []
    return [f for f in findings if not f.suppressed_by and f.rank >= index]


def counts(findings: List[Finding]) -> Dict[str, int]:
    result = {name: 0 for name in SEVERITIES}
    for finding in findings:
        if not finding.suppressed_by:
            result[SEVERITIES[finding.rank]] += 1
    return result

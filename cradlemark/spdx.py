"""Readers for the SBOM formats the toolchains produce.

* SPDX 2.2 / 2.3 tag-value, written by Zephyr's ``west spdx``
* SPDX 2.2 / 2.3 JSON, written by ``esp-idf-sbom``
* CycloneDX 1.4 to 1.6 JSON, written by ``esp-idf-sbom``

Only the package-level information is kept: name, version, supplier, identifiers
(purl and CPE), licence and how many files each package contributed. File-level
detail stays in the toolchain's own documents, which the action keeps untouched.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

NOASSERTION = "NOASSERTION"


@dataclass
class SpdxPackage:
    spdx_id: str
    name: str = ""
    version: str = ""
    supplier: str = ""
    download_location: str = ""
    license_concluded: str = ""
    license_declared: str = ""
    purpose: str = ""
    purls: List[str] = field(default_factory=list)
    cpes: List[str] = field(default_factory=list)
    comment: str = ""
    checksums: Dict[str, str] = field(default_factory=dict)
    file_ids: List[str] = field(default_factory=list)


@dataclass
class SpdxDocument:
    name: str = ""
    namespace: str = ""
    spdx_version: str = ""
    creators: List[str] = field(default_factory=list)
    packages: List[SpdxPackage] = field(default_factory=list)
    relationships: List[Tuple[str, str, str]] = field(default_factory=list)
    described: List[str] = field(default_factory=list)

    def package(self, spdx_id: str) -> Optional[SpdxPackage]:
        for package in self.packages:
            if package.spdx_id == spdx_id:
                return package
        return None


def clean(value: Optional[str]) -> str:
    """Return the value, or an empty string for SPDX 'no information' markers."""
    if value is None:
        return ""
    value = str(value).strip()
    if value in (NOASSERTION, "NONE", ""):
        return ""
    return value


# --------------------------------------------------------------------------
# SPDX tag-value
# --------------------------------------------------------------------------

def _iter_tag_values(text: str):
    """Yield (tag, value) pairs, joining <text>...</text> blocks over lines."""
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ":" not in line:
            continue
        tag, _, value = line.partition(":")
        tag = tag.strip()
        value = value.strip()
        if value.startswith("<text>"):
            body = value[len("<text>"):]
            while "</text>" not in body and index < len(lines):
                body += "\n" + lines[index]
                index += 1
            body = body.split("</text>", 1)[0]
            value = body.strip()
        yield tag, value


def parse_tag_value(text: str) -> SpdxDocument:
    doc = SpdxDocument()
    current: Optional[SpdxPackage] = None
    in_file = False
    file_id = ""

    for tag, value in _iter_tag_values(text):
        if tag == "SPDXVersion":
            doc.spdx_version = value
        elif tag == "DocumentName":
            doc.name = value
        elif tag == "DocumentNamespace":
            doc.namespace = value
        elif tag == "Creator":
            doc.creators.append(value)
        elif tag == "Relationship":
            parts = value.split()
            if len(parts) >= 3:
                rel = (parts[0], parts[1], parts[2])
                doc.relationships.append(rel)
                if parts[0] == "SPDXRef-DOCUMENT" and parts[1] == "DESCRIBES":
                    doc.described.append(parts[2])
        elif tag == "PackageName":
            current = SpdxPackage(spdx_id="", name=value)
            doc.packages.append(current)
            in_file = False
        elif tag == "FileName":
            in_file = True
            file_id = ""
        elif tag == "SnippetSPDXID":
            in_file = True
        elif tag == "SPDXID":
            if in_file:
                file_id = value
                if current is not None:
                    current.file_ids.append(file_id)
            elif current is not None and not current.spdx_id:
                current.spdx_id = value
        elif current is None or in_file:
            continue
        elif tag == "PackageVersion":
            current.version = value
        elif tag == "PackageSupplier":
            current.supplier = value
        elif tag == "PackageDownloadLocation":
            current.download_location = value
        elif tag == "PackageLicenseConcluded":
            current.license_concluded = value
        elif tag == "PackageLicenseDeclared":
            current.license_declared = value
        elif tag == "PrimaryPackagePurpose":
            current.purpose = value
        elif tag == "PackageComment":
            current.comment = value
        elif tag == "PackageChecksum":
            algo, _, digest = value.partition(":")
            current.checksums[algo.strip().upper()] = digest.strip()
        elif tag == "ExternalRef":
            _add_external_ref(current, value)

    for package in doc.packages:
        if not package.spdx_id:
            package.spdx_id = "SPDXRef-" + package.name
    return doc


def _add_external_ref(package: SpdxPackage, value: str) -> None:
    parts = value.split(None, 2)
    if len(parts) != 3:
        return
    _category, ref_type, locator = parts
    _add_ref(package, ref_type, locator)


def _add_ref(package: SpdxPackage, ref_type: str, locator: str) -> None:
    ref_type = ref_type.lower()
    locator = locator.strip()
    if ref_type == "purl" and locator not in package.purls:
        package.purls.append(locator)
    elif ref_type in ("cpe23type", "cpe22type") and locator not in package.cpes:
        package.cpes.append(locator)


# --------------------------------------------------------------------------
# SPDX JSON
# --------------------------------------------------------------------------

def parse_spdx_json(data: dict) -> SpdxDocument:
    doc = SpdxDocument(
        name=data.get("name", ""),
        namespace=data.get("documentNamespace", ""),
        spdx_version=data.get("spdxVersion", ""),
        creators=list((data.get("creationInfo") or {}).get("creators") or []),
    )
    for raw in data.get("packages") or []:
        package = SpdxPackage(
            spdx_id=raw.get("SPDXID", ""),
            name=raw.get("name", ""),
            version=raw.get("versionInfo", ""),
            supplier=raw.get("supplier", ""),
            download_location=raw.get("downloadLocation", ""),
            license_concluded=raw.get("licenseConcluded", ""),
            license_declared=raw.get("licenseDeclared", ""),
            purpose=raw.get("primaryPackagePurpose", ""),
            comment=raw.get("comment", ""),
            file_ids=list(raw.get("hasFiles") or []),
        )
        for checksum in raw.get("checksums") or []:
            algo = str(checksum.get("algorithm", "")).upper()
            if algo:
                package.checksums[algo] = checksum.get("checksumValue", "")
        for ref in raw.get("externalRefs") or []:
            _add_ref(package, ref.get("referenceType", ""), ref.get("referenceLocator", ""))
        doc.packages.append(package)
    for rel in data.get("relationships") or []:
        triple = (
            rel.get("spdxElementId", ""),
            rel.get("relationshipType", ""),
            rel.get("relatedSpdxElement", ""),
        )
        doc.relationships.append(triple)
        if triple[0] == "SPDXRef-DOCUMENT" and triple[1] == "DESCRIBES":
            doc.described.append(triple[2])
    for described in data.get("documentDescribes") or []:
        if described not in doc.described:
            doc.described.append(described)
    return doc


def load_spdx_file(path: str) -> SpdxDocument:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    if text.lstrip().startswith("{"):
        return parse_spdx_json(json.loads(text))
    return parse_tag_value(text)


# --------------------------------------------------------------------------
# CycloneDX JSON
# --------------------------------------------------------------------------

@dataclass
class CdxComponent:
    bom_ref: str
    name: str
    version: str = ""
    type: str = ""
    supplier: str = ""
    purl: str = ""
    cpes: List[str] = field(default_factory=list)
    licenses: str = ""


@dataclass
class CdxStatement:
    """A VEX statement embedded in a CycloneDX document."""

    vuln_id: str
    state: str
    justification: str = ""
    detail: str = ""
    refs: List[str] = field(default_factory=list)


@dataclass
class CdxDocument:
    spec_version: str = ""
    root: Optional[CdxComponent] = None
    components: List[CdxComponent] = field(default_factory=list)
    dependencies: Dict[str, List[str]] = field(default_factory=dict)
    statements: List[CdxStatement] = field(default_factory=list)


def _cdx_component(raw: dict) -> CdxComponent:
    supplier = raw.get("supplier") or {}
    licenses = []
    for entry in raw.get("licenses") or []:
        if entry.get("expression"):
            licenses.append(entry["expression"])
        elif entry.get("license"):
            lic = entry["license"]
            licenses.append(lic.get("id") or lic.get("name") or "")
    cpes = []
    if raw.get("cpe"):
        cpes.append(raw["cpe"])
    for prop in raw.get("properties") or []:
        if prop.get("name") in ("cdx:cpe", "cradlemark:cpe") and prop.get("value"):
            cpes.append(prop["value"])
    return CdxComponent(
        bom_ref=raw.get("bom-ref", "") or raw.get("name", ""),
        name=raw.get("name", ""),
        version=raw.get("version", ""),
        type=raw.get("type", ""),
        supplier=supplier.get("name", "") if isinstance(supplier, dict) else "",
        purl=raw.get("purl", ""),
        cpes=cpes,
        licenses=" AND ".join(lic for lic in licenses if lic),
    )


def parse_cyclonedx(data: dict) -> CdxDocument:
    doc = CdxDocument(spec_version=str(data.get("specVersion", "")))
    metadata = data.get("metadata") or {}
    if metadata.get("component"):
        doc.root = _cdx_component(metadata["component"])

    def walk(components):
        for raw in components or []:
            doc.components.append(_cdx_component(raw))
            walk(raw.get("components"))

    walk(data.get("components"))
    for dep in data.get("dependencies") or []:
        doc.dependencies[dep.get("ref", "")] = list(dep.get("dependsOn") or [])
    for vuln in data.get("vulnerabilities") or []:
        analysis = vuln.get("analysis") or {}
        doc.statements.append(
            CdxStatement(
                vuln_id=vuln.get("id", ""),
                state=analysis.get("state", ""),
                justification=analysis.get("justification", ""),
                detail=analysis.get("detail", ""),
                refs=[a.get("ref", "") for a in vuln.get("affects") or [] if a.get("ref")],
            )
        )
    return doc


def load_cyclonedx_file(path: str) -> CdxDocument:
    with open(path, "r", encoding="utf-8") as handle:
        return parse_cyclonedx(json.load(handle))

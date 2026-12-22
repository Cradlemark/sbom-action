"""The product SBOM the action writes for Zephyr builds.

A product is the firmware you ship. It has one or more images (the application,
and with sysbuild also a bootloader or a network-core image), and each image is
built from components: your application code, Zephyr itself and the modules that
contributed code to the image.

The action writes the same product as SPDX 2.3 JSON and CycloneDX 1.6 JSON.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from . import __version__

TOOL_NAME = "cradlemark-sbom-action"

# Component kinds map to SPDX primaryPackagePurpose and CycloneDX component types.
SPDX_PURPOSE = {
    "application": "APPLICATION",
    "operating-system": "OPERATING-SYSTEM",
    "library": "LIBRARY",
    "framework": "FRAMEWORK",
    "firmware": "FIRMWARE",
}


@dataclass
class Component:
    key: str
    name: str
    version: str = ""
    kind: str = "library"
    supplier: str = ""
    purls: List[str] = field(default_factory=list)
    cpes: List[str] = field(default_factory=list)
    license: str = ""
    download_location: str = ""
    description: str = ""
    images: List[str] = field(default_factory=list)
    files: int = 0
    enriched: List[str] = field(default_factory=list)


@dataclass
class ImageFile:
    name: str
    sha256: str
    size: int


@dataclass
class Image:
    name: str
    default: bool = False
    files: List[ImageFile] = field(default_factory=list)
    components: List[str] = field(default_factory=list)
    board: str = ""


@dataclass
class Product:
    name: str
    version: str
    supplier: str = ""
    toolchain: str = ""
    toolchain_version: str = ""
    images: List[Image] = field(default_factory=list)
    components: Dict[str, Component] = field(default_factory=dict)
    files: List[ImageFile] = field(default_factory=list)
    excluded: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def add_component(self, component: Component, image: str) -> Component:
        existing = self.components.get(component.key)
        if existing is None:
            self.components[component.key] = component
            existing = component
        else:
            _merge_into(existing, component)
        if image and image not in existing.images:
            existing.images.append(image)
        return existing


def _merge_into(target: Component, other: Component) -> None:
    for attr in ("version", "supplier", "license", "download_location", "description"):
        if not getattr(target, attr) and getattr(other, attr):
            setattr(target, attr, getattr(other, attr))
    for purl in other.purls:
        if purl not in target.purls:
            target.purls.append(purl)
    for cpe in other.cpes:
        if cpe not in target.cpes:
            target.cpes.append(cpe)
    for item in other.enriched:
        if item not in target.enriched:
            target.enriched.append(item)
    target.files = max(target.files, other.files)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _supplier_value(supplier: str) -> str:
    if not supplier:
        return "NOASSERTION"
    if supplier.startswith(("Organization:", "Person:")):
        return supplier
    return f"Organization: {supplier}"


def supplier_name(supplier: str) -> str:
    for prefix in ("Organization:", "Person:"):
        if supplier.startswith(prefix):
            return supplier[len(prefix):].strip()
    return supplier.strip()


def _spdx_id(prefix: str, name: str) -> str:
    safe = "".join(ch if ch.isalnum() or ch in ".-" else "-" for ch in name)
    return f"SPDXRef-{prefix}-{safe}"


# --------------------------------------------------------------------------
# SPDX 2.3 JSON
# --------------------------------------------------------------------------

def to_spdx(product: Product, timestamp: Optional[str] = None) -> dict:
    timestamp = timestamp or utc_now()
    product_id = _spdx_id("Product", product.name)
    packages: List[dict] = []
    relationships: List[dict] = [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": product_id}
    ]

    product_package = {
        "SPDXID": product_id,
        "name": product.name,
        "versionInfo": product.version,
        "supplier": _supplier_value(product.supplier),
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "primaryPackagePurpose": "FIRMWARE",
        "comment": f"Product SBOM built from the {product.toolchain} build data.",
    }
    if product.files:
        product_package["packageFileName"] = product.files[0].name
        product_package["checksums"] = [{"algorithm": "SHA256", "checksumValue": product.files[0].sha256}]
        if len(product.files) > 1:
            others = "; ".join(f"{f.name} sha256:{f.sha256}" for f in product.files[1:])
            product_package["comment"] += f" Other build outputs: {others}"
    packages.append(product_package)

    component_ids: Dict[str, str] = {}
    used_ids = set()
    for component in product.components.values():
        spdx_id = _spdx_id("Component", component.name)
        while spdx_id in used_ids:
            spdx_id += "-x"
        used_ids.add(spdx_id)
        component_ids[component.key] = spdx_id
        package = {
            "SPDXID": spdx_id,
            "name": component.name,
            "versionInfo": component.version,
            "supplier": _supplier_value(component.supplier),
            "downloadLocation": component.download_location or "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": component.license or "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": SPDX_PURPOSE.get(component.kind, "LIBRARY"),
        }
        refs = [
            {"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": purl}
            for purl in component.purls
        ] + [
            {"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": cpe}
            for cpe in component.cpes
        ]
        if refs:
            package["externalRefs"] = refs
        comment = component.description
        if component.enriched:
            added = ", ".join(component.enriched)
            comment = (comment + " " if comment else "") + (
                f"Added by {TOOL_NAME} from the build data because the toolchain SBOM lacked it: {added}."
            )
        if comment:
            package["comment"] = comment
        if not package["versionInfo"]:
            del package["versionInfo"]
        packages.append(package)

    for image in product.images:
        image_id = _spdx_id("Image", image.name)
        package = {
            "SPDXID": image_id,
            "name": image.name,
            "versionInfo": product.version,
            "supplier": _supplier_value(product.supplier),
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": "FIRMWARE",
        }
        if image.files:
            primary = image.files[0]
            package["packageFileName"] = primary.name
            package["checksums"] = [{"algorithm": "SHA256", "checksumValue": primary.sha256}]
            if len(image.files) > 1:
                others = "; ".join(f"{f.name} sha256:{f.sha256}" for f in image.files[1:])
                package["comment"] = f"Other build outputs of this image: {others}"
        packages.append(package)
        relationships.append(
            {"spdxElementId": product_id, "relationshipType": "CONTAINS", "relatedSpdxElement": image_id}
        )
        for key in image.components:
            if key in component_ids:
                relationships.append(
                    {"spdxElementId": image_id, "relationshipType": "CONTAINS", "relatedSpdxElement": component_ids[key]}
                )

    namespace_slug = "".join(ch if ch.isalnum() or ch in ".-_" else "-" for ch in f"{product.name}-{product.version}")
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{product.name} {product.version}",
        "documentNamespace": f"https://cradlemark.com/spdxdocs/{namespace_slug}-{uuid.uuid4()}",
        "creationInfo": {
            "created": timestamp,
            "creators": [f"Tool: {TOOL_NAME}-{__version__}"]
            + ([_supplier_value(product.supplier)] if product.supplier else []),
            "comment": (
                f"Merged from the SPDX documents that {product.toolchain} wrote for this build. "
                "The original documents, with file-level detail, are kept alongside this file."
            ),
        },
        "documentDescribes": [product_id],
        "packages": packages,
        "relationships": relationships,
    }
    extracted = _extracted_licenses(packages)
    if extracted:
        document["hasExtractedLicensingInfos"] = extracted
    return document


_LICENSE_REF_RE = re.compile(r"\bLicenseRef-[A-Za-z0-9.\-]+")


def _extracted_licenses(packages: List[dict]) -> List[dict]:
    """Declare every LicenseRef- the packages use, as SPDX 2.3 requires.

    Toolchains name licences outside the SPDX list this way (nRF Connect SDK code
    is under LicenseRef-Nordic-5-Clause). Their documents don't carry the licence
    text either, so the declaration points at the component's source.
    """
    refs: List[str] = []
    for package in packages:
        for key in ("licenseConcluded", "licenseDeclared"):
            for ref in _LICENSE_REF_RE.findall(package.get(key, "")):
                if ref not in refs:
                    refs.append(ref)
    return [
        {
            "licenseId": ref,
            "name": ref[len("LicenseRef-"):],
            "extractedText": (
                f"{ref} is named in SPDX-License-Identifier tags in the component's source files. "
                "Its full text is in the component's source."
            ),
            "comment": "Declared by the Cradlemark SBOM action, which copies licence expressions from the toolchain's documents.",
        }
        for ref in sorted(refs)
    ]


# --------------------------------------------------------------------------
# CycloneDX 1.6 JSON
# --------------------------------------------------------------------------

def _cdx_license(expression: str) -> List[dict]:
    # An SPDX expression is valid CycloneDX for single licences too, and unlike
    # license.id it doesn't fail validation on identifiers the schema doesn't list.
    return [{"expression": expression}] if expression else []


_CDX_TYPE = {
    "application": "application",
    "operating-system": "operating-system",
    "library": "library",
    "framework": "framework",
    "firmware": "firmware",
}


def to_cyclonedx(product: Product, timestamp: Optional[str] = None) -> dict:
    timestamp = timestamp or utc_now()
    product_ref = "product"
    root: dict = {
        "type": "firmware",
        "bom-ref": product_ref,
        "name": product.name,
        "version": product.version,
    }
    if product.supplier:
        root["supplier"] = {"name": supplier_name(product.supplier)}
    if product.files:
        root["hashes"] = [{"alg": "SHA-256", "content": product.files[0].sha256}]
        root["properties"] = [
            {"name": f"cradlemark:file:{f.name}:sha256", "value": f.sha256} for f in product.files
        ]

    components: List[dict] = []
    dependencies: List[dict] = []
    image_refs: List[str] = []
    for image in product.images:
        ref = f"image:{image.name}"
        image_refs.append(ref)
        entry: dict = {"type": "firmware", "bom-ref": ref, "name": image.name, "version": product.version}
        if product.supplier:
            entry["supplier"] = {"name": supplier_name(product.supplier)}
        if image.files:
            entry["hashes"] = [{"alg": "SHA-256", "content": image.files[0].sha256}]
            entry["properties"] = [
                {"name": f"cradlemark:file:{f.name}:sha256", "value": f.sha256} for f in image.files
            ]
        if image.board:
            entry.setdefault("properties", []).append({"name": "cradlemark:board", "value": image.board})
        components.append(entry)
        dependencies.append({"ref": ref, "dependsOn": [f"component:{key}" for key in image.components]})

    for component in product.components.values():
        ref = f"component:{component.key}"
        entry = {
            "type": _CDX_TYPE.get(component.kind, "library"),
            "bom-ref": ref,
            "name": component.name,
        }
        if component.version:
            entry["version"] = component.version
        if component.supplier:
            entry["supplier"] = {"name": supplier_name(component.supplier)}
        if component.purls:
            entry["purl"] = component.purls[0]
        if component.cpes:
            entry["cpe"] = component.cpes[0]
        licenses = _cdx_license(component.license)
        if licenses:
            entry["licenses"] = licenses
        if component.description:
            entry["description"] = component.description
        if component.download_location and component.download_location.startswith(("git+", "http")):
            entry["externalReferences"] = [{"type": "vcs", "url": vcs_url(component.download_location)}]
        properties = [{"name": "cradlemark:purl", "value": p} for p in component.purls[1:]]
        properties += [{"name": "cradlemark:cpe", "value": c} for c in component.cpes[1:]]
        if component.enriched:
            properties.append({"name": "cradlemark:added-from-build-data", "value": ",".join(component.enriched)})
        properties.append({"name": "cradlemark:images", "value": ",".join(component.images)})
        entry["properties"] = properties
        components.append(entry)
        dependencies.append({"ref": ref, "dependsOn": []})

    dependencies.insert(0, {"ref": product_ref, "dependsOn": image_refs})
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "lifecycles": [{"phase": "build"}],
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": TOOL_NAME,
                        "version": __version__,
                        "supplier": {"name": "Cradlemark"},
                        "externalReferences": [{"type": "website", "url": "https://cradlemark.com"}],
                    }
                ]
            },
            "component": root,
            **({"manufacturer": {"name": supplier_name(product.supplier)}} if product.supplier else {}),
        },
        "components": components,
        "dependencies": dependencies,
    }


def vcs_url(location: str) -> str:
    """'git+https://host/repo.git@rev' -> 'https://host/repo.git'."""
    url = location[4:] if location.startswith("git+") else location
    scheme, sep, rest = url.partition("://")
    if "@" in rest.split("/", 1)[-1]:
        rest = rest.rsplit("@", 1)[0]
    return scheme + sep + rest


def write_json(data: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)
        handle.write("\n")


def component_rows(product: Product) -> List[Tuple[str, str, str, str]]:
    """(name, version, supplier, identifiers) rows, for the job summary."""
    rows = []
    for component in sorted(product.components.values(), key=lambda c: (c.kind != "application", c.name.lower())):
        ids = []
        if component.cpes:
            ids.append("CPE")
        if component.purls:
            ids.append("purl")
        rows.append((component.name, component.version, supplier_name(component.supplier), ", ".join(ids)))
    return rows

"""Generate a standards-compliant SPDX 2.3 JSON SBOM for DatumLatch container releases."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from datumlatch import __version__ as _PKG_VERSION

_ROOT_DISTS = (
    "typer",
    "rich",
    "PyYAML",
    "tree-sitter",
    "tree-sitter-cpp",
)

_CLASSIFIER_SPDX = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: BSD License": "BSD-3-Clause",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
}

_DEP_NAME_RE = re.compile(r"^([A-Za-z0-9_.-]+)")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _detect_spdx_license(meta: importlib.metadata.PackageMetadata) -> str:
    expr = (meta.get("License-Expression") or "").strip()
    if expr and expr.upper() != "UNKNOWN":
        return expr[:80]
    raw_lic = (meta.get("License") or "").strip()
    if raw_lic and raw_lic.upper() != "UNKNOWN":
        first_line = raw_lic.splitlines()[0].strip()[:80]
        low = first_line.lower()
        if low in ("mit", "mit license"):
            return "MIT"
        if low in ("apache-2.0", "apache 2.0", "apache license 2.0"):
            return "Apache-2.0"
        if "bsd-2" in low or "2-clause bsd" in low:
            return "BSD-2-Clause"
        if "bsd-3" in low or "3-clause bsd" in low or "bsd" == low:
            return "BSD-3-Clause"
        if low in ("isc", "lgpl-3.0-only", "gpl-3.0-only", "mpl-2.0", "psf-2.0"):
            return low.upper() if low in ("isc", "mpl-2.0", "psf-2.0") else first_line
    for cls in meta.get_all("Classifier") or ():
        if cls in _CLASSIFIER_SPDX:
            return _CLASSIFIER_SPDX[cls]
    return "NOASSERTION"


def _collect_runtime_dists() -> List[str]:
    ordered: List[str] = []
    seen: Set[str] = set()
    queue: List[str] = list(_ROOT_DISTS)
    while queue:
        dist = queue.pop(0)
        key = dist.lower().replace("_", "-")
        if key in seen:
            continue
        seen.add(key)
        ordered.append(dist)
        try:
            reqs = importlib.metadata.requires(dist) or []
        except importlib.metadata.PackageNotFoundError:
            reqs = []
        for req in reqs:
            # Skip optional extras unless core runtime
            if re.search(r";\s*.*\bextra\s*==", req):
                continue
            name_part = re.sub(r"\[[^\]]*\]", "", req.split(";", 1)[0]).strip()
            m = _DEP_NAME_RE.match(name_part)
            if m:
                dep_name = m.group(1)
                dep_key = dep_name.lower().replace("_", "-")
                if dep_key not in seen:
                    queue.append(dep_name)
    return ordered


def build_spdx_sbom(
    *,
    image_tag: str = f"ghcr.io/aiman003516/datumlatch:{_PKG_VERSION}",
    tarball_path: Optional[Path] = None,
    created_utc: Optional[str] = None,
) -> Dict[str, Any]:
    """Construct an SPDX 2.3 JSON document describing the DatumLatch open-source runtime and dependencies."""
    ts = created_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    tar_sha = _sha256_file(tarball_path) if tarball_path and tarball_path.exists() else None
    tar_size = tarball_path.stat().st_size if tarball_path and tarball_path.exists() else None

    packages: List[Dict[str, Any]] = [
        {
            "name": "datumlatch",
            "SPDXID": "SPDXRef-Package-datumlatch",
            "versionInfo": _PKG_VERSION,
            "downloadLocation": "https://github.com/Aiman003516/datumlatch",
            "filesAnalyzed": False,
            "supplier": "Person: Aiman Alshalfi (support@datumlatch.dev)",
            "licenseConcluded": "Apache-2.0",
            "licenseDeclared": "Apache-2.0",
            "copyrightText": "Copyright 2026 Aiman Alshalfi",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": (
                        f"pkg:oci/datumlatch@sha256:{tar_sha}?arch=amd64&os=linux&tag={_PKG_VERSION}"
                        if tar_sha
                        else f"pkg:oci/datumlatch?arch=amd64&os=linux&tag={_PKG_VERSION}"
                    ),
                }
            ],
            **(
                {
                    "checksums": [{"algorithm": "SHA256", "checksumValue": tar_sha}],
                    "comment": f"Archive {tarball_path.name} ({tar_size} bytes), inspectable Apache-2.0 Python runtime as non-root user.",
                }
                if tar_sha and tarball_path
                else {}
            ),
        },
        {
            "name": "python-runtime",
            "SPDXID": "SPDXRef-Package-python312-slim",
            "versionInfo": "3.12",
            "downloadLocation": "https://hub.docker.com/_/python",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "PSF-2.0",
            "copyrightText": "NOASSERTION",
        },
    ]

    relationships: List[Dict[str, str]] = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Package-datumlatch",
        },
        {
            "spdxElementId": "SPDXRef-Package-datumlatch",
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": "SPDXRef-Package-python312-slim",
        },
    ]

    for dist_name in _collect_runtime_dists():
        try:
            meta = importlib.metadata.metadata(dist_name)
            ver = importlib.metadata.version(dist_name)
            lic = _detect_spdx_license(meta)
            canon_name = meta.get("Name") or dist_name
        except importlib.metadata.PackageNotFoundError:
            ver = "unknown"
            lic = "NOASSERTION"
            canon_name = dist_name
        spdx_id = f"SPDXRef-Package-{canon_name.lower().replace('_', '-')}"
        packages.append(
            {
                "name": canon_name,
                "SPDXID": spdx_id,
                "versionInfo": ver,
                "downloadLocation": f"https://pypi.org/project/{canon_name}/{ver}/",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": lic,
                "copyrightText": "NOASSERTION",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": f"pkg:pypi/{canon_name.lower()}@{ver}",
                    }
                ],
            }
        )
        relationships.append(
            {
                "spdxElementId": "SPDXRef-Package-datumlatch",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": spdx_id,
            }
        )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"datumlatch-{_PKG_VERSION}-sbom",
        "documentNamespace": f"https://datumlatch.dev/spdx/datumlatch-{_PKG_VERSION}-{tar_sha or 'oss'}",
        "creationInfo": {
            "created": ts,
            "creators": [
                f"Tool: datumlatch-sbom-generator-{_PKG_VERSION}",
                "Person: Aiman Alshalfi (support@datumlatch.dev)",
            ],
        },
        "packages": packages,
        "relationships": relationships,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate SPDX 2.3 JSON SBOM for DatumLatch")
    parser.add_argument("--tarball", type=Path, default=None, help="Optional release tarball to hash into SPDX checksums")
    parser.add_argument("--out", type=Path, required=True, help="Output SPDX JSON path")
    args = parser.parse_args()

    doc = build_spdx_sbom(tarball_path=args.tarball)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"SPDX SBOM written: {args.out}")


if __name__ == "__main__":
    main()

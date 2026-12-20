"""Workspace-level SPDX 2.3 SBOM generator for ROS 2 repositories (`package.xml`, `pyproject.toml`, and `requirements*.txt`)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from datumlatch import __version__

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ModuleNotFoundError:  # pragma: no cover
        tomllib = None  # type: ignore[assignment]

_SKIP_DIRS = frozenset({".git", "build", "install", "log", ".venv", "venv", "node_modules", "__pycache__"})
_REQ_SPLIT_RE = re.compile(r"^([A-Za-z0-9_.-]+)(.*)$")

_ROS_SPDX_LICENSE_MAP = {
    "apache 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "bsd": "BSD-3-Clause",
    "bsd-3": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "mit": "MIT",
    "lgplv3": "LGPL-3.0-only",
    "lgpl-3.0": "LGPL-3.0-only",
    "gplv3": "GPL-3.0-only",
    "gpl-3.0": "GPL-3.0-only",
    "mpl-2.0": "MPL-2.0",
    "cc0-1.0": "CC0-1.0",
}


def _normalize_ros_spdx_license(raw: str) -> str:
    clean = " ".join(raw.split()).strip()
    if not clean:
        return "NOASSERTION"
    low = clean.lower()
    if low in _ROS_SPDX_LICENSE_MAP:
        return _ROS_SPDX_LICENSE_MAP[low]
    if clean in _ROS_SPDX_LICENSE_MAP.values():
        return clean
    return "NOASSERTION"


def _safe_parse_xml(path: Path) -> Optional[ET.Element]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if re.search(r"<!(?:DOCTYPE|ENTITY)\b", text, re.IGNORECASE):
        return None
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        return None


def _spdx_safe_id(raw: str) -> str:
    return re.sub(r"[^A-Za-z0-9.-]", "-", raw)


def _iter_manifests(root: Path) -> Tuple[List[Path], List[Path], List[Path]]:
    pkg_xmls: List[Path] = []
    pyprojects: List[Path] = []
    reqs: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fname in sorted(filenames):
            p = Path(dirpath) / fname
            low = fname.lower()
            if low == "package.xml":
                pkg_xmls.append(p)
            elif low == "pyproject.toml":
                pyprojects.append(p)
            elif low == "requirements.txt" or (low.startswith("requirements") and low.endswith(".txt")):
                reqs.append(p)
    return pkg_xmls, pyprojects, reqs


def build_workspace_spdx_sbom(
    root: Path,
    *,
    commit_sha: str = "HEAD",
    created_utc: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an SPDX 2.3 JSON SBOM over a ROS 2 workspace's `package.xml`, `pyproject.toml`, and `requirements*.txt`."""
    resolved_root = root.resolve()
    ts = created_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    pkg_xmls, pyprojects, reqs = _iter_manifests(resolved_root)

    packages: List[Dict[str, Any]] = []
    relationships: List[Dict[str, str]] = []
    seen_spdx_ids: Set[str] = set()
    seen_rels: Set[Tuple[str, str, str]] = set()

    def add_rel(src: str, rel_type: str, dst: str) -> None:
        key = (src, rel_type, dst)
        if key not in seen_rels:
            seen_rels.add(key)
            relationships.append(
                {
                    "spdxElementId": src,
                    "relationshipType": rel_type,
                    "relatedSpdxElement": dst,
                }
            )

    root_id = f"SPDXRef-Workspace-{_spdx_safe_id(resolved_root.name or 'ros2-workspace')}"
    packages.append(
        {
            "name": resolved_root.name or "ros2-workspace",
            "SPDXID": root_id,
            "versionInfo": commit_sha[:12] if commit_sha else "HEAD",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "comment": f"ROS 2 workspace root scanned offline by datumlatch {__version__}.",
        }
    )
    seen_spdx_ids.add(root_id)
    add_rel("SPDXRef-DOCUMENT", "DESCRIBES", root_id)

    def add_dep_pkg(spdx_id: str, name: str, ver: str, lic: str, purl: str, parent_id: str) -> None:
        if spdx_id not in seen_spdx_ids:
            seen_spdx_ids.add(spdx_id)
            packages.append(
                {
                    "name": name,
                    "SPDXID": spdx_id,
                    "versionInfo": ver or "NOASSERTION",
                    "downloadLocation": "NOASSERTION",
                    "filesAnalyzed": False,
                    "licenseConcluded": "NOASSERTION",
                    "licenseDeclared": lic or "NOASSERTION",
                    "copyrightText": "NOASSERTION",
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceType": "purl",
                            "referenceLocator": purl,
                        }
                    ],
                }
            )
        add_rel(parent_id, "DEPENDS_ON", spdx_id)

    # Pass 1: register all workspace ROS packages first so sibling dependencies resolve cleanly
    parsed_pkg_elems: List[Tuple[Path, ET.Element, str, str, str]] = []
    workspace_pkg_ids: Dict[str, str] = {}
    for px in pkg_xmls:
        elem = _safe_parse_xml(px)
        if elem is None:
            continue
        pname = (elem.findtext("name") or px.parent.name).strip()
        pver = (elem.findtext("version") or "0.0.0").strip()
        plic = _normalize_ros_spdx_license(elem.findtext("license") or "")
        pkg_id = f"SPDXRef-ROS-{_spdx_safe_id(pname)}"
        workspace_pkg_ids[pname] = pkg_id
        parsed_pkg_elems.append((px, elem, pname, pver, plic))
        if pkg_id not in seen_spdx_ids:
            seen_spdx_ids.add(pkg_id)
            packages.append(
                {
                    "name": pname,
                    "SPDXID": pkg_id,
                    "versionInfo": pver,
                    "downloadLocation": "NOASSERTION",
                    "filesAnalyzed": False,
                    "licenseConcluded": "NOASSERTION",
                    "licenseDeclared": plic,
                    "copyrightText": "NOASSERTION",
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceType": "purl",
                            "referenceLocator": f"pkg:ros/{pname}@{pver}",
                        }
                    ],
                }
            )
        add_rel(root_id, "CONTAINS", pkg_id)

    # Pass 2: record deduplicated dependencies (linking sibling workspace packages cleanly)
    for _px, elem, pname, _pver, _plic in parsed_pkg_elems:
        pkg_id = workspace_pkg_ids[pname]
        for tag in ("depend", "build_depend", "exec_depend", "build_export_depend"):
            for dep in elem.findall(tag):
                dname = (dep.text or "").strip()
                if not dname or dname == pname:
                    continue
                if dname in workspace_pkg_ids:
                    add_rel(pkg_id, "DEPENDS_ON", workspace_pkg_ids[dname])
                else:
                    dep_id = f"SPDXRef-ROSDep-{_spdx_safe_id(dname)}"
                    add_dep_pkg(dep_id, dname, "NOASSERTION", "NOASSERTION", f"pkg:ros/{dname}", pkg_id)

    for pp in pyprojects:
        if tomllib is None:
            continue
        try:
            data = tomllib.loads(pp.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        proj = data.get("project", {}) if isinstance(data, dict) else {}
        if not isinstance(proj, dict):
            continue
        deps = proj.get("dependencies", [])
        if isinstance(deps, list):
            for spec in deps:
                if not isinstance(spec, str):
                    continue
                clean_spec = re.sub(r"\[[^\]]*\]", "", spec.split(";", 1)[0]).strip()
                m = _REQ_SPLIT_RE.match(clean_spec)
                if m:
                    dname = m.group(1)
                    ver = m.group(2).strip() or "NOASSERTION"
                    add_dep_pkg(
                        f"SPDXRef-PyPI-{_spdx_safe_id(dname.lower())}",
                        dname,
                        ver,
                        "NOASSERTION",
                        f"pkg:pypi/{dname.lower()}",
                        root_id,
                    )

    for rf in reqs:
        try:
            lines = rf.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            stripped = line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith("-"):
                continue
            clean_spec = re.sub(r"\[[^\]]*\]", "", stripped.split(";", 1)[0]).strip()
            m = _REQ_SPLIT_RE.match(clean_spec)
            if m:
                dname = m.group(1)
                ver = m.group(2).strip() or "NOASSERTION"
                add_dep_pkg(
                    f"SPDXRef-PyPI-{_spdx_safe_id(dname.lower())}",
                    dname,
                    ver,
                    "NOASSERTION",
                    f"pkg:pypi/{dname.lower()}",
                    root_id,
                )

    digest_seed = hashlib.sha256(
        json.dumps(sorted(seen_spdx_ids)).encode("utf-8")
    ).hexdigest()[:16]

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{resolved_root.name}-workspace-sbom",
        "documentNamespace": f"https://datumlatch.dev/spdx/{_spdx_safe_id(resolved_root.name)}-{digest_seed}",
        "creationInfo": {
            "created": ts,
            "creators": [
                f"Tool: datumlatch-{__version__}",
            ],
        },
        "packages": packages,
        "relationships": relationships,
    }


def write_workspace_spdx_sbom(
    root: Path,
    output_path: Path,
    *,
    commit_sha: str = "HEAD",
) -> Path:
    """Write SPDX 2.3 JSON SBOM for a ROS 2 workspace to `output_path`."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = build_workspace_spdx_sbom(root, commit_sha=commit_sha)
    output_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return output_path

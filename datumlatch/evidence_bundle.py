"""Deterministic Pre-Release Verification & Traceability Evidence Pack generator."""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import os
import re
from pathlib import Path, PureWindowsPath
from typing import Dict, List, Optional

from datumlatch import __version__
from datumlatch.models import ProScanReport

_PEER_LINE_RE = re.compile(r"^(.*):(\d+)$")

EXECUTED_RULES = [
    "PRO-QOS001",
    "PRO-QOS002",
    "PRO-QOS003",
    "PRO-QOS005",
    "PRO-LC001",
    "PRO-LC002",
    "PRO-LC003",
    "PRO-LC004",
    "PRO-LC006",
    "PRO-RC001",
    "PRO-MIG001",
]


def _sha256_canonical(obj: object) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _rel_posix(path_str: str, root_path: str) -> str:
    try:
        p = Path(path_str).resolve()
        r = Path(root_path).resolve()
        if r.is_file():
            return p.name if p == r else p.as_posix()
        rel = p.relative_to(r)
        return p.name if str(rel) == "." else rel.as_posix()
    except (OSError, ValueError):
        if "\\" in path_str:
            wp = PureWindowsPath(path_str)
            return wp.name or wp.as_posix()
        return Path(path_str).name if Path(path_str).name else Path(path_str).as_posix()


def _normalize_peer(peer_location: str, root_path: str) -> str:
    if not peer_location:
        return ""
    m = _PEER_LINE_RE.match(peer_location)
    if m:
        return f"{_rel_posix(m.group(1), root_path)}:{m.group(2)}"
    return _rel_posix(peer_location, root_path)


def build_evidence_manifest(
    report: ProScanReport,
    commit_sha: str = "HEAD",
    git_dirty: bool = False,
    license_mode: Optional[str] = None,
    license_meta: Optional[Dict[str, object]] = None,
) -> Dict[str, object]:
    """Construct a pre-release verification manifest supporting EU 2023/1230 Annex IV Part A traceability (not Tool Class T2/T3 qualified)."""
    urdf_digest = _sha256_canonical(
        {
            "links": sorted(report.urdf.links),
            "joints": sorted(report.urdf.joints),
            "ros2_control_joints": sorted(report.urdf.ros2_control_joints),
            "files": sorted(_rel_posix(p, report.root_path) for p in report.urdf.source_files),
        }
    )

    serialized_findings = [
        {
            **dataclasses.asdict(f),
            "file_path": _rel_posix(f.file_path, report.root_path),
            "peer_location": _normalize_peer(f.peer_location, report.root_path),
            "severity": f.severity.value,
            "domain": f.domain.value,
            "compliance_clauses": list(f.compliance_clauses),
        }
        for f in report.findings
    ]

    serialized_suppressed = [
        {
            "rule_id": f.rule_id,
            "file_path": _rel_posix(f.file_path, report.root_path),
            "line": int(f.line),
            "suppressed_by": f.suppressed_by,
        }
        for f in report.suppressed_findings
    ]

    target_name = Path(report.root_path).resolve().name or report.root_path
    core_payload: Dict[str, object] = {
        "schema_version": "1.1.0",
        "tool": f"datumlatch/{__version__}",
        "target": target_name,
        "commit_sha": commit_sha,
        "git_dirty": bool(git_dirty),
        "gate_status": "FAIL" if report.blocking_count > 0 else "PASS",
        "executed_rules": list(EXECUTED_RULES),
        "external_xacro_includes": report.urdf.has_external_xacro_includes,
        "warnings": list(report.warnings),
        "parse_errors": list(report.parse_errors),
        "metrics": {
            "files_scanned": report.files_scanned,
            "urdf_links_indexed": len(report.urdf.links),
            "urdf_joints_indexed": len(report.urdf.joints),
            "ros2_control_joints_indexed": len(report.urdf.ros2_control_joints),
            "endpoints_analyzed": report.endpoints_analyzed,
            "launch_nodes_analyzed": report.launch_nodes_analyzed,
            "blocking_findings": report.blocking_count,
            "suppressed_findings": len(report.suppressed_findings),
            "severity_summary": report.summary_by_severity(),
        },
        "urdf_topology_sha256": urdf_digest,
        "scanned_file_hashes": dict(sorted(report.scanned_file_hashes.items())),
        "standards_coverage": [
            "EU Machinery Regulation (Regulation (EU) 2023/1230) Annex IV Part A: Software & Configuration Verification Records",
            "ISO 10218-1/2:2025: Industrial Robot Pre-Release Configuration Traceability",
            "ISO 3691-4:2023: Driverless Industrial Trucks & AMR Pre-Release Contract Verification",
            "EU Cyber Resilience Act (Regulation (EU) 2024/2847) Annex I Parts I & II: Secure-by-Default Configuration Integrity & SBOM Traceability",
        ],
        "tool_qualification": (
            "Static Analyzer Scope Disclosure (unqualified engineering CI aid; not qualified under IEC 61508-3 Tool Class T2/T3): "
            "Offline verification relies on tree-sitter-cpp AST, Python AST, YAML parsing, and bounded static Xacro expansion "
            "without compiling C++ templates or booting a live ROS graph. External $(find ...) Xacro includes, runtime-computed "
            "topics, and dynamic node composition may escape static analysis."
        ),
        "disclaimer": (
            "Engineering traceability artifact supporting pre-release verification and change control. "
            "Does not certify functional safety (PL/SIL), replace hardware-in-the-loop testing, or replace Notified Body conformity assessment."
        ),
        "findings": serialized_findings,
        "suppressed_findings_details": serialized_suppressed,
    }
    if license_mode:
        core_payload["license_mode"] = license_mode
    if license_meta:
        core_payload["license"] = license_meta

    signing_secret = os.environ.get("DATUMLATCH_EVIDENCE_HMAC_KEY", "").strip()
    core_payload["integrity"] = (
        {
            "mode": "hmac-sha256",
            "signed_field": "manifest_sha256",
            "note": "HMAC-SHA256 computed over manifest_sha256 (canonical payload excluding hmac_sha256 and manifest_sha256).",
        }
        if signing_secret
        else {
            "mode": "unsigned_sha256_manifest",
            "note": "Attach CI OIDC/KMS signature or set DATUMLATCH_EVIDENCE_HMAC_KEY for cryptographic non-repudiation.",
        }
    )

    manifest_sha = _sha256_canonical(core_payload)
    if signing_secret:
        core_payload["integrity"]["hmac_sha256"] = hmac.new(  # type: ignore[index]
            signing_secret.encode("utf-8"), manifest_sha.encode("utf-8"), hashlib.sha256
        ).hexdigest()
    core_payload["manifest_sha256"] = manifest_sha
    return core_payload


def write_evidence_bundle(
    report: ProScanReport,
    output_dir: Path,
    commit_sha: str = "HEAD",
    git_dirty: bool = False,
    license_mode: Optional[str] = None,
    license_meta: Optional[Dict[str, object]] = None,
) -> Dict[str, Path]:
    """Write `evidence_manifest.json` and `compliance_report.md` into `output_dir`."""
    output_dir.mkdir(parents=True, exist_ok=True)
    manifest = build_evidence_manifest(
        report,
        commit_sha=commit_sha,
        git_dirty=git_dirty,
        license_mode=license_mode,
        license_meta=license_meta,
    )

    manifest_path = output_dir / "evidence_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    md_lines: List[str] = [
        "# DatumLatch Pre-Release Verification Evidence Report",
        "",
        f"- **Gate Verdict:** `{manifest['gate_status']}`",
        f"- **Target Workspace:** `{manifest['target']}`",
        f"- **Commit SHA:** `{commit_sha}` (`git_dirty={git_dirty}`)",
        f"- **Manifest SHA-256:** `{manifest['manifest_sha256']}`",
        f"- **URDF Topology SHA-256:** `{manifest['urdf_topology_sha256']}`",
        f"- **Integrity Mode:** `{manifest['integrity']['mode']}`",  # type: ignore[index]
        f"- **Files Scanned:** {report.files_scanned} | **Endpoints Analyzed:** {report.endpoints_analyzed} | **Launch Nodes:** {report.launch_nodes_analyzed}",
        "",
    ]
    if report.suppressed_findings:
        md_lines.append(f"- **Inline Suppressions (`datumlatch-ignore`):** {len(report.suppressed_findings)}")
        md_lines.append("")
    if report.warnings:
        md_lines.append("### Tool Scope Warnings")
        for w in report.warnings:
            md_lines.append(f"- {w}")
        md_lines.append("")

    if not report.findings:
        md_lines.append("PASS: Zero DDS QoS, Launch, YAML, ros2_control, or URDF contract violations detected.")
    else:
        md_lines.extend(
            [
                "| Severity | Rule | Domain | Location | Finding |",
                "|---|---|---|---|---|",
            ]
        )
        for f in report.findings:
            loc = f"`{Path(f.file_path).name}:{f.line}`"
            safe_msg = f.message.replace("|", "\\|").replace("\n", " ")
            md_lines.append(
                f"| **{f.severity.value.upper()}** | `{f.rule_id}` | `{f.domain.value}` | {loc} | {safe_msg} |"
            )

    md_lines.extend(
        [
            "",
            f"*Tool Scope Disclosure: {manifest['tool_qualification']}*",
            "",
            f"*Disclaimer: {manifest['disclaimer']}*",
        ]
    )

    report_path = output_dir / "compliance_report.md"
    report_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    return {"manifest": manifest_path, "report": report_path}

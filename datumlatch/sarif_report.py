"""SARIF 2.1.0 serializer compliant with GitHub Code Scanning, GitLab SAST SARIF Ingestion, and VS Code."""

from __future__ import annotations

import json
import re
from pathlib import Path, PureWindowsPath
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from datumlatch import __version__
from datumlatch.models import ProScanReport, Severity

_SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

_SEV_TO_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}

_SEV_TO_SECURITY_SCORE = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.5",
}

_RULE_CATALOG: Dict[str, Tuple[str, str, str, str]] = {
    "PRO-QOS001": (
        "DDS RxO Reliability Mismatch",
        "Publisher offers BEST_EFFORT while subscriber requests RELIABLE, preventing DDS endpoint matching.",
        "error",
        "9.5",
    ),
    "PRO-QOS002": (
        "Latched-on-Change State Loss",
        "Publisher uses TRANSIENT_LOCAL and emits only on change while subscriber uses VOLATILE durability.",
        "error",
        "7.5",
    ),
    "PRO-QOS003": (
        "DDS RxO Durability Mismatch",
        "Publisher offers VOLATILE durability while subscriber requests TRANSIENT_LOCAL, blocking DDS delivery.",
        "error",
        "7.5",
    ),
    "PRO-QOS005": (
        "DDS XML Profile QoS or Discovery Conflict",
        "FastDDS/CycloneDDS XML profiles conflict across XML files, against C++/Python endpoints, or disable multicast without inline peers.",
        "error",
        "7.5",
    ),
    "PRO-LC001": (
        "Undeclared Launch Argument",
        "Launch file references LaunchConfiguration without a matching DeclareLaunchArgument, inline default, or parent IncludeLaunchDescription.",
        "error",
        "7.5",
    ),
    "PRO-LC002": (
        "Launch-to-YAML Node Name Drift",
        "YAML parameter root keys do not match the launched node name or wildcard /**.",
        "error",
        "7.5",
    ),
    "PRO-LC003": (
        "URDF Frame or Joint Mismatch",
        "Controller or navigation YAML references a link or joint name absent from repository URDF/Xacro definitions.",
        "error",
        "9.5",
    ),
    "PRO-LC004": (
        "YAML Parameter Type Mismatch",
        "YAML literal type disagrees with package-scoped C++, rclpy, or generate_parameter_library type declarations.",
        "error",
        "7.5",
    ),
    "PRO-LC006": (
        "Root-Slash Topic or Remap Overrides PushRosNamespace",
        "Launch remapping or node endpoint uses a leading slash under a namespaced launch/package, bypassing multi-robot isolation.",
        "error",
        "7.5",
    ),
    "PRO-RC001": (
        "ros2_control Hardware Interface or Joint Contract Mismatch",
        "Controller YAML requests a command/state/gpio interface or URDF joint absent from <ros2_control>.",
        "error",
        "9.5",
    ),
    "PRO-MIG001": (
        "ROS 2 Humble -> Jazzy/Lyrical Twist vs TwistStamped Drift",
        "Publisher/subscriber cmd_vel endpoints or Nav2/DiffDriveController stamped velocity booleans conflict across ROS 2 distributions.",
        "error",
        "7.5",
    ),
}

_PEER_WITH_LINE_RE = re.compile(r"^(.*):(\d+)$")


def _relative_uri(file_path: str, root_path: str) -> str:
    try:
        p = Path(file_path).resolve()
        r = Path(root_path).resolve()
        if r.is_file():
            return quote(p.name, safe="/-_.~")
        rel = p.relative_to(r)
        uri_str = p.name if str(rel) == "." else rel.as_posix()
        return quote(uri_str, safe="/-_.~")
    except (OSError, ValueError):
        leaf = (
            PureWindowsPath(file_path).name
            if ("\\" in file_path or re.match(r"^[A-Za-z]:", file_path))
            else Path(file_path).name
        )
        return quote(leaf, safe="/-_.~")


def _parse_peer_location(peer_location: str) -> Optional[Tuple[str, int]]:
    if not peer_location:
        return None
    m = _PEER_WITH_LINE_RE.match(peer_location)
    if m:
        return m.group(1), max(1, int(m.group(2)))
    return peer_location, 1


def build_sarif_report(
    report: ProScanReport,
    include_suppressed: bool = False,
) -> Dict[str, Any]:
    """Convert a `ProScanReport` into a schema-valid SARIF 2.1.0 dictionary."""
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    selected = list(report.findings) + (list(report.suppressed_findings) if include_suppressed else [])
    for f in selected:
        sec_score = _SEV_TO_SECURITY_SCORE[f.severity]
        if f.rule_id not in rules_by_id:
            short_title, full_desc, default_lvl, default_score = _RULE_CATALOG.get(
                f.rule_id,
                (
                    f"DatumLatch {f.domain.value} contract check ({f.rule_id})",
                    f.suggestion or f.message,
                    _SEV_TO_SARIF_LEVEL[f.severity],
                    sec_score,
                ),
            )
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f"{f.domain.value}:{f.rule_id}",
                "shortDescription": {"text": short_title},
                "fullDescription": {"text": full_desc},
                "defaultConfiguration": {"level": default_lvl},
                "properties": {
                    "tags": ["robotics", "ros2", f.domain.value],
                    "compliance": list(f.compliance_clauses),
                    "security-severity": default_score,
                },
            }

        rel_uri = _relative_uri(f.file_path, report.root_path)
        entry: Dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": _SEV_TO_SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.message} Fix: {f.suggestion}"},
            "properties": {
                "security-severity": sec_score,
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": rel_uri},
                        "region": {"startLine": max(1, int(f.line))},
                    }
                }
            ],
        }
        if f.suppressed_by:
            entry["suppressions"] = [
                {
                    "kind": "inSource",
                    "status": "accepted",
                    "justification": f.suppressed_by,
                }
            ]
        parsed_peer = _parse_peer_location(f.peer_location)
        if parsed_peer is not None:
            peer_file, peer_ln = parsed_peer
            # SARIF 2.1.0 schema mandates relatedLocation.id >= 1
            entry["relatedLocations"] = [
                {
                    "id": 1,
                    "physicalLocation": {
                        "artifactLocation": {"uri": _relative_uri(peer_file, report.root_path)},
                        "region": {"startLine": peer_ln},
                    },
                    "message": {"text": "Contract peer endpoint"},
                }
            ]
        results.append(entry)

    run_obj: Dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "DatumLatch",
                "semanticVersion": __version__,
                "informationUri": "https://datumlatch.dev",
                "rules": list(rules_by_id.values()),
            }
        },
        "results": results,
    }

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [run_obj],
    }


def write_sarif_report(
    report: ProScanReport,
    output_path: Path,
    include_suppressed: bool = False,
) -> Path:
    """Serialize SARIF 2.1.0 report to `output_path` cleanly."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    sarif = build_sarif_report(report, include_suppressed=include_suppressed)
    output_path.write_text(json.dumps(sarif, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return output_path

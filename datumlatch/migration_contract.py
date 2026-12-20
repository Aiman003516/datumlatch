"""Humble -> Jazzy / Lyrical migration contract verifier (Twist vs TwistStamped drift)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import yaml

from datumlatch.models import ContractDomain, ContractFinding, EndpointContract, Severity

_MIGRATION_CLAUSES = (
    "ROS 2 Humble -> Jazzy/Lyrical Migration: Twist vs TwistStamped cmd_vel compatibility",
    "EU Machinery Regulation (EU) 2023/1230 Annex IV Part A: Software verification & change-control records",
)

_CMD_VEL_BASENAMES = frozenset({"cmd_vel", "cmd_vel_smoothed", "cmd_vel_nav"})


def _is_cmd_vel_topic(topic: str) -> bool:
    clean = topic.lstrip("/")
    leaf = clean.split("/")[-1]
    return leaf in _CMD_VEL_BASENAMES


def _normalize_twist_msg(msg_type: str) -> str:
    """Return 'twist_stamped', 'twist', or '' for ROS 2 geometry velocity endpoints."""
    low = msg_type.replace(".", "::").lower()
    if not low:
        return ""
    leaf = low.split("::")[-1].split("/")[-1]
    if leaf == "twiststamped":
        return "twist_stamped"
    if leaf == "twist":
        return "twist"
    return ""


def _walk_yaml_params(obj: object) -> Iterable[Tuple[str, Dict[str, Any]]]:
    if not isinstance(obj, dict):
        return
    for key, val in obj.items():
        if isinstance(val, dict):
            if isinstance(val.get("ros__parameters"), dict):
                yield str(key), val["ros__parameters"]
            yield from _walk_yaml_params(val)


def _find_line(raw_lines: List[str], token: str) -> int:
    for idx, line in enumerate(raw_lines, 1):
        if token in line:
            return idx
    return 1


def _distro_variant_group(yf: Path, root: Optional[Path] = None) -> str:
    """Isolate explicit distro-split directories or file suffixes using workspace-relative paths."""
    try:
        rel_parts = [p.lower() for p in (yf.relative_to(root).parts[:-1] if root else yf.parts[:-1])]
    except ValueError:
        rel_parts = [p.lower() for p in yf.parts[:-1]]
    stem_tokens = [tok for tok in re.split(r"[-_.]+", yf.stem.lower()) if tok]
    tokens = set(rel_parts) | set(stem_tokens)
    for d in ("humble", "jazzy", "kilted", "lyrical", "rolling"):
        if d in tokens:
            return d
    return "shared"


def verify_migration_contracts(
    yaml_files: Iterable[Path],
    endpoints: Iterable[EndpointContract],
    remaps: Optional[Dict[str, str]] = None,
    root: Optional[Path] = None,
) -> List[ContractFinding]:
    """Detect definite Humble -> Jazzy/Lyrical Twist vs TwistStamped interface mismatches."""
    findings: List[ContractFinding] = []
    remaps = remaps or {}

    # 1) Cross-node C++/Python endpoint type conflict on cmd_vel-style topics (Twist vs TwistStamped)
    ep_by_topic: Dict[str, List[EndpointContract]] = {}
    for ep in endpoints:
        t_raw = remaps.get(ep.topic, ep.resolved_topic)
        t_norm = t_raw.lstrip("/")
        if _is_cmd_vel_topic(t_norm) and _normalize_twist_msg(ep.msg_type):
            ep_by_topic.setdefault(t_norm, []).append(ep)

    seen_ep: set[Tuple[str, int, str, int]] = set()
    for t_norm, eps in sorted(ep_by_topic.items()):
        pubs = [e for e in eps if e.role == "publisher"]
        subs = [e for e in eps if e.role == "subscriber"]

        # Skip dual-support nodes where the same file or class exposes BOTH Twist and TwistStamped publishers
        pub_kinds_by_file: Dict[str, Set[str]] = {}
        sub_kinds_by_file: Dict[str, Set[str]] = {}
        for p in pubs:
            pub_kinds_by_file.setdefault(p.file_path, set()).add(_normalize_twist_msg(p.msg_type))
        for s in subs:
            sub_kinds_by_file.setdefault(s.file_path, set()).add(_normalize_twist_msg(s.msg_type))

        is_bare = "/" not in t_norm
        for pub in pubs:
            if len(pub_kinds_by_file.get(pub.file_path, set())) > 1:
                continue
            p_kind = _normalize_twist_msg(pub.msg_type)
            for sub in subs:
                if len(sub_kinds_by_file.get(sub.file_path, set())) > 1:
                    continue
                if is_bare and pub.package_name and sub.package_name and pub.package_name != sub.package_name:
                    continue
                s_kind = _normalize_twist_msg(sub.msg_type)
                if p_kind and s_kind and p_kind != s_kind:
                    key = (sub.file_path, sub.line, pub.file_path, pub.line)
                    if key in seen_ep:
                        continue
                    seen_ep.add(key)
                    findings.append(
                        ContractFinding(
                            rule_id="PRO-MIG001",
                            severity=Severity.HIGH,
                            domain=ContractDomain.MIGRATION,
                            file_path=sub.file_path,
                            line=sub.line,
                            peer_location=f"{pub.file_path}:{pub.line}",
                            message=(
                                f"ROS 2 Twist vs TwistStamped drift on `{t_norm}`: publisher uses `{pub.msg_type}` "
                                f"while subscriber expects `{sub.msg_type}` (common Humble -> Jazzy/Lyrical break)."
                            ),
                            suggestion="Align both endpoints to `geometry_msgs/msg/TwistStamped` (or enable `enable_stamped_cmd_vel: true`).",
                            compliance_clauses=_MIGRATION_CLAUSES,
                        )
                    )

    # 2) Nav2 `enable_stamped_cmd_vel` vs ros2_control `DiffDriveController` stamped expectation
    # Entries: (is_stamped_expected, explicit_bool_or_None, file_path, line, controller_key, distro_group)
    diff_drive_entries: List[Tuple[bool, Optional[bool], Path, int, str, str]] = []
    nav2_entries: List[Tuple[bool, Path, int, str, str]] = []

    for yf in yaml_files:
        try:
            raw = yf.read_text(encoding="utf-8", errors="replace")
            raw_lines = raw.splitlines()
            docs = list(yaml.safe_load_all(raw))
        except (OSError, yaml.YAMLError):
            continue

        dgroup = _distro_variant_group(yf, root=root)
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            cm = doc.get("controller_manager")
            dd_names: Set[str] = set()
            if isinstance(cm, dict) and isinstance(cm.get("ros__parameters"), dict):
                for cname, cfg in cm["ros__parameters"].items():
                    if isinstance(cfg, dict) and "DiffDriveController" in str(cfg.get("type", "")):
                        dd_names.add(str(cname))

            for key, params in _walk_yaml_params(doc):
                is_dd = key in dd_names or "diff_drive" in key.lower() or "base_controller" in key.lower()
                if is_dd:
                    if isinstance(params.get("use_stamped_vel"), bool):
                        val = params["use_stamped_vel"]
                        diff_drive_entries.append(
                            (val, val, yf, _find_line(raw_lines, "use_stamped_vel"), key, dgroup)
                        )
                    elif key in dd_names or any(
                        k in params for k in ("wheel_radius", "wheel_separation", "left_wheel_names", "right_wheel_names")
                    ):
                        # In Jazzy/Lyrical, `use_stamped_vel` was removed and DiffDriveController expects TwistStamped unconditionally
                        diff_drive_entries.append(
                            (True, None, yf, _find_line(raw_lines, key), key, dgroup)
                        )

                if isinstance(params.get("enable_stamped_cmd_vel"), bool):
                    nav2_entries.append(
                        (params["enable_stamped_cmd_vel"], yf, _find_line(raw_lines, "enable_stamped_cmd_vel"), key, dgroup)
                    )

    seen_yaml_pairs: Set[Tuple[str, int, str, int]] = set()
    for dd_stamped, explicit_flag, dd_path, dd_ln, dd_key, dd_grp in diff_drive_entries:
        for nav_val, nav_path, nav_ln, nav_key, nav_grp in nav2_entries:
            # Avoid cross-comparing separate distro subdirectories (`humble/` vs `jazzy/`)
            if dd_grp != "shared" and nav_grp != "shared" and dd_grp != nav_grp:
                continue
            if dd_stamped == nav_val:
                continue
            # If DiffDriveController omits `use_stamped_vel` entirely, only flag when Nav2 disables stamped cmd_vel (`false`)
            if explicit_flag is None and nav_val is True:
                continue

            pair_key = (str(nav_path), nav_ln, str(dd_path), dd_ln)
            if pair_key in seen_yaml_pairs:
                continue
            seen_yaml_pairs.add(pair_key)

            if explicit_flag is None:
                msg = (
                    f"Jazzy/Lyrical DiffDriveController (`{dd_key}`, which removed `use_stamped_vel` and defaults to TwistStamped) "
                    f"conflicts with `{nav_key}.enable_stamped_cmd_vel=false`."
                )
                sug = "Set `enable_stamped_cmd_vel: true` in Nav2 controller/velocity_smoother/collision_monitor params for Jazzy/Lyrical."
            else:
                msg = (
                    f"Humble -> Jazzy/Lyrical cmd_vel mismatch: `{nav_key}.enable_stamped_cmd_vel={nav_val}` "
                    f"conflicts with `{dd_key}.use_stamped_vel={explicit_flag}`."
                )
                sug = (
                    "Set `enable_stamped_cmd_vel: true` to match TwistStamped (and drop `use_stamped_vel` when migrating to Jazzy/Lyrical)."
                    if not nav_val
                    else "Align both controller configs to TwistStamped (`enable_stamped_cmd_vel: true`)."
                )

            findings.append(
                ContractFinding(
                    rule_id="PRO-MIG001",
                    severity=Severity.CRITICAL,
                    domain=ContractDomain.MIGRATION,
                    file_path=str(nav_path),
                    line=nav_ln,
                    peer_location=f"{dd_path}:{dd_ln}",
                    message=msg,
                    suggestion=sug,
                    compliance_clauses=_MIGRATION_CLAUSES,
                )
            )

    return findings

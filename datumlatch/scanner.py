"""Unified system-contract scanner orchestrating Launch/YAML/URDF/ros2_control and DDS QoS verification."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from datumlatch.dds_qos_contract import (
    _extract_controller_instance_map,
    _extract_custom_cpp_qos_presets,
    extract_cpp_endpoints,
    extract_python_endpoints,
    verify_dds_qos_contracts,
)
from datumlatch.launch_yaml_contract import verify_launch_yaml_contracts
from datumlatch.migration_contract import verify_migration_contracts
from datumlatch.models import ContractFinding, EndpointContract, ProScanReport, Severity
from datumlatch.urdf_extractor import extract_urdf_topology

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        "build",
        "install",
        "log",
        "node_modules",
        ".pytest_cache",
    }
)

_CPP_EXTS = frozenset({".cpp", ".cc", ".cxx", ".hpp", ".hh", ".h"})
_YAML_EXTS = frozenset({".yaml", ".yml"})
_URDF_EXTS = frozenset({".urdf", ".xacro"})

_SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


def _relative_parts(path: Path, root: Path) -> tuple[str, ...]:
    try:
        return path.relative_to(root).parts
    except ValueError:
        return (path.name,)


def _is_test_path(path: Path, root: Path) -> bool:
    rel_parts = {p.lower() for p in _relative_parts(path, root)[:-1]}
    if any(p in {"test", "tests", "testing"} or p.endswith(("_test", "_tests")) for p in rel_parts):
        return True
    stem = path.stem.lower()
    return stem.startswith(("test_", "integration_test_")) or stem.endswith(("_test", "_tester"))


def _iter_workspace_files(root: Path, include_tests: bool = False) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _SKIP_DIRS
            and (include_tests or (d.lower() not in {"test", "tests", "testing"} and not d.lower().endswith(("_test", "_tests"))))
        )
        for fname in sorted(filenames):
            p = Path(dirpath) / fname
            if not include_tests and _is_test_path(p, root):
                continue
            yield p


def _is_launch_file(path: Path, root: Path) -> bool:
    if path.name.endswith((".launch.py", ".launch.xml", ".launch.yaml", ".launch.yml")):
        return True
    rel_dirs = [part.lower() for part in _relative_parts(path, root)[:-1]]
    return "launch" in rel_dirs and path.suffix.lower() in (".py", ".xml", ".yaml", ".yml")


def _rel_posix_key(path: Path, root: Path) -> str:
    try:
        if root.is_file():
            return path.name
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


_IGNORE_DIRECTIVE_RE = re.compile(
    r"(?://|#|<!--|/\*)\s*datumlatch-ignore\s*:\s*((?:PRO-[A-Za-z0-9]+|ALL)(?:[\s,]+(?:PRO-[A-Za-z0-9]+|ALL))*)(?:\s*(?:--(?!>)|\||;|:)?\s*((?:(?!\s*(?:-->|\*/)\s*$).)*?))?\s*(?:-->|\*/)?\s*$",
    re.IGNORECASE,
)


def _extract_ignore_directives(files: Iterable[Path]) -> Dict[Tuple[str, int], Tuple[Set[str], str]]:
    """Collect `//`, `#`, `/* ... */`, and `<!-- ... -->` `datumlatch-ignore: RULE` comments."""
    directives: Dict[Tuple[str, int], Tuple[Set[str], str]] = {}
    for fp in files:
        try:
            lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
            fkey = str(fp.resolve())
        except OSError:
            continue
        for idx, line in enumerate(lines, 1):
            m = _IGNORE_DIRECTIVE_RE.search(line)
            if not m:
                continue
            raw_rules = {tok.strip().upper() for tok in re.split(r"[\s,]+", m.group(1).strip()) if tok.strip()}
            if not raw_rules:
                continue
            reason = (m.group(2) or "").strip()
            just = f"inSource `datumlatch-ignore` at {fp.name}:{idx}" + (f" ({reason})" if reason else "")
            # Apply to inline statement on same line AND immediately following line if comment sits on its own line
            code_before = line[: m.start()].strip()
            targets = [idx] if code_before else [idx, idx + 1]
            for t_line in targets:
                cur_rules, cur_just = directives.get((fkey, t_line), (set(), just))
                directives[(fkey, t_line)] = (cur_rules | raw_rules, cur_just)
    return directives


def _partition_suppressed_findings(
    findings: List[ContractFinding],
    directives: Dict[Tuple[str, int], Tuple[Set[str], str]],
) -> Tuple[List[ContractFinding], List[ContractFinding]]:
    """Separate findings suppressed via inline `datumlatch-ignore` while keeping SARIF audit metadata."""
    from dataclasses import replace

    active: List[ContractFinding] = []
    suppressed: List[ContractFinding] = []
    for f in findings:
        try:
            fkey = str(Path(f.file_path).resolve())
        except OSError:
            fkey = f.file_path
        match = directives.get((fkey, int(f.line)))
        if match and (f.rule_id.upper() in match[0] or "ALL" in match[0]):
            suppressed.append(replace(f, suppressed_by=match[1]))
        else:
            active.append(f)
    return active, suppressed


def _run_scan_internal(
    target: Path,
    include_tests: bool = False,
) -> ProScanReport:
    """Internal workspace scanner implementation."""
    all_files = list(_iter_workspace_files(target, include_tests=include_tests))
    urdf_files = [p for p in all_files if p.suffix.lower() in _URDF_EXTS]
    cpp_files = [p for p in all_files if p.suffix.lower() in _CPP_EXTS]
    py_files = [p for p in all_files if p.suffix.lower() == ".py"]
    yaml_files = [p for p in all_files if p.suffix.lower() in _YAML_EXTS]
    xml_files = [p for p in all_files if p.suffix.lower() == ".xml"]
    launch_files = [p for p in all_files if _is_launch_file(p, target)]

    warnings: List[str] = []
    urdf = extract_urdf_topology(urdf_files)
    ctrl_map = _extract_controller_instance_map(yaml_files)
    custom_presets = _extract_custom_cpp_qos_presets(cpp_files)

    raw_endpoints: List[EndpointContract] = []
    for cf in cpp_files:
        raw_endpoints.extend(extract_cpp_endpoints(cf, controller_map=ctrl_map, custom_presets=custom_presets))
    for pf in py_files:
        raw_endpoints.extend(extract_python_endpoints(pf))

    launch_findings, launch_node_count, remaps = verify_launch_yaml_contracts(
        launch_files=launch_files,
        yaml_files=yaml_files,
        cpp_files=cpp_files,
        py_files=py_files,
        endpoints=raw_endpoints,
        urdf=urdf,
        warnings_out=warnings,
    )

    qos_findings, endpoint_count = verify_dds_qos_contracts(
        cpp_files=cpp_files,
        py_files=py_files,
        yaml_files=yaml_files,
        xml_files=xml_files,
        remaps=remaps,
        preextracted_endpoints=raw_endpoints,
    )

    migration_findings = verify_migration_contracts(
        yaml_files=yaml_files,
        endpoints=raw_endpoints,
        remaps=remaps,
        root=target,
    )

    combined = sorted(
        launch_findings + qos_findings + migration_findings,
        key=lambda f: (_SEVERITY_RANK[f.severity], f.file_path, f.line, f.rule_id, f.peer_location, f.message),
    )
    scanned_unique = sorted(set(urdf_files + cpp_files + py_files + yaml_files + xml_files))
    ignore_directives = _extract_ignore_directives(scanned_unique + launch_files)
    all_findings, suppressed_findings = _partition_suppressed_findings(combined, ignore_directives)

    file_hashes: Dict[str, str] = {}
    for sf in scanned_unique:
        try:
            file_hashes[_rel_posix_key(sf, target)] = hashlib.sha256(sf.read_bytes()).hexdigest()
        except OSError:
            continue

    return ProScanReport(
        root_path=str(target),
        files_scanned=len(scanned_unique),
        urdf=urdf,
        endpoints_analyzed=endpoint_count,
        launch_nodes_analyzed=launch_node_count,
        findings=all_findings,
        suppressed_findings=suppressed_findings,
        scanned_file_hashes=file_hashes,
        warnings=warnings,
    )


def scan_workspace(target: Path, include_tests: bool = False) -> ProScanReport:
    """Scan a ROS 2 repository or package directory deterministically offline."""
    return _run_scan_internal(target, include_tests=include_tests)


def count_git_repos(target: Path) -> int:
    """Count distinct git repositories (including submodule `.git` files) inside `target`."""
    if target.is_file():
        return 1
    count = 0
    for dirpath, dirnames, filenames in os.walk(target):
        if ".git" in dirnames or ".git" in filenames:
            count += 1
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d not in (".venv", "venv", "build", "install", "node_modules")]
    return max(1, count)


def resolve_commit_state(target: Path, requested: str = "HEAD") -> Tuple[str, bool]:
    """Resolve full 40-char git commit SHA and working-tree dirty state without running repo hooks or fsmonitor."""
    git_dir = target.parent if target.is_file() else target
    sha = requested
    dirty = False
    git_base = [
        "git",
        "-c",
        "safe.directory=*",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.pager=cat",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "diff.external=false",
        "-C",
        str(git_dir),
    ]
    git_env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"}
    try:
        if requested == "HEAD":
            res = subprocess.run(
                [*git_base, "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                timeout=3,
                env=git_env,
            )
            if res.returncode == 0 and res.stdout.strip():
                sha = res.stdout.strip()
        flt = subprocess.run(
            [*git_base, "config", "--local", "--get-regexp", r"^filter\."],
            capture_output=True,
            text=True,
            timeout=3,
            env=git_env,
        )
        if flt.returncode == 0 and flt.stdout.strip():
            # Skip `git status` when local clean/smudge filters are configured to block repo-config code execution
            return sha, False
        st = subprocess.run(
            [*git_base, "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=3,
            env=git_env,
        )
        if st.returncode == 0 and st.stdout.strip():
            dirty = True
    except (OSError, subprocess.SubprocessError):
        pass
    return sha, dirty


def resolve_commit_sha(target: Path, requested: str = "HEAD") -> str:
    """Resolve full 40-char git commit SHA when `--commit-sha` defaults to `HEAD`."""
    sha, _ = resolve_commit_state(target, requested)
    return sha

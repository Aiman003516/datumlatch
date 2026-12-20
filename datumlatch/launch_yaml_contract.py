"""Cross-file ROS 2 Launch <-> YAML <-> URDF <-> ros2_control <-> tree-sitter/generate_parameter_library analyzer."""

from __future__ import annotations

import ast
import difflib
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import tree_sitter_cpp
import yaml
from tree_sitter import Language, Node, Parser

from datumlatch.dds_qos_contract import strip_cpp_comments
from datumlatch.models import (
    ContractDomain,
    ContractFinding,
    DeclaredParamSpec,
    EndpointContract,
    LaunchNodeContract,
    Severity,
    URDFTopology,
)
from datumlatch.urdf_extractor import STANDARD_ROS_FRAMES

_CPP_LANGUAGE = Language(tree_sitter_cpp.language())

_CONTRACT_COMPLIANCE_CLAUSES = (
    "EU Machinery Regulation (EU) 2023/1230 Annex IV Part A: Software, parameter & configuration verification evidence",
    "ISO 10218-1/2:2025 / ISO 3691-4:2023: Deterministic joint, frame, ros2_control, and launch bindings",
    "EU CRA (Regulation (EU) 2024/2847) Annex I Parts I & II: Secure-by-default release configuration traceability",
)

_GLOBAL_ALLOWED_TOPICS = frozenset(
    {
        "/clock",
        "/tf",
        "/tf_static",
        "/diagnostics",
        "/rosout",
        "/parameter_events",
        "/clicked_point",
        "/initialpose",
        "/goal_pose",
        "/robot_description",
        "/joint_states",
        "/estop",
        "/emergency_stop",
    }
)

_FRAME_YAML_KEYS = frozenset(
    {
        "frame_id",
        "child_frame_id",
        "base_frame",
        "odom_frame",
        "map_frame",
        "robot_base_frame",
        "base_link_frame",
        "odom_frame_id",
        "base_frame_id",
    }
)

_JOINT_LIST_KEYS = frozenset({"joints", "left_wheel_names", "right_wheel_names"})
_JOINT_SCALAR_KEYS = frozenset(
    {
        "front_left_wheel_name",
        "front_right_wheel_name",
        "rear_left_wheel_name",
        "rear_right_wheel_name",
    }
)

_VAR_SUB_RE = re.compile(r"\$\([^)]+\)|\$\{[^}]+\}|<[^>]+>")


def _infer_package_name(path: Path) -> str:
    cur = path.parent
    for _ in range(6):
        if (cur / "package.xml").exists():
            return cur.name
        if cur.parent == cur:
            break
        cur = cur.parent
    return ""


def _clean_substituted_id(raw: str) -> str:
    return _VAR_SUB_RE.sub("", raw.strip()).lstrip("_/").strip()


def _str_const(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _dotted_name(node: ast.AST) -> str:
    parts: List[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _extract_yaml_refs_from_expr(
    expr: Optional[ast.AST],
    arg_defaults: Dict[str, List[str]],
    yaml_vars: Dict[str, Tuple[List[str], bool]],
) -> Tuple[List[str], bool]:
    """Resolve `.yaml`/`.yml` file references through `ParameterFile`, `RewrittenYaml`, `PathJoinSubstitution`, and vars."""
    if expr is None:
        return [], False
    lit = _str_const(expr)
    if lit:
        return ([lit] if lit.endswith((".yaml", ".yml")) else []), False
    if isinstance(expr, ast.Name):
        if expr.id in yaml_vars:
            return list(yaml_vars[expr.id][0]), yaml_vars[expr.id][1]
        if expr.id in arg_defaults:
            return list(arg_defaults[expr.id]), False
        return [], False
    if isinstance(expr, ast.Call):
        cname = _dotted_name(expr.func).split(".")[-1]
        if cname == "LaunchConfiguration":
            cfg = _str_const(expr.args[0]) if expr.args else None
            if not cfg:
                for kw in expr.keywords:
                    if kw.arg == "variable_name":
                        cfg = _str_const(kw.value)
            if cfg and cfg in arg_defaults:
                return list(arg_defaults[cfg]), False
            for kw in expr.keywords:
                if kw.arg == "default":
                    return _extract_yaml_refs_from_expr(kw.value, arg_defaults, yaml_vars)
            return [], False
        if cname == "RewrittenYaml":
            src_node: Optional[ast.AST] = expr.args[0] if expr.args else None
            for kw in expr.keywords:
                if kw.arg == "source_file":
                    src_node = kw.value
                    break
            files, _ = _extract_yaml_refs_from_expr(src_node, arg_defaults, yaml_vars)
            return files, True
        if cname == "ParameterFile":
            inner_node: Optional[ast.AST] = expr.args[0] if expr.args else None
            for kw in expr.keywords:
                if kw.arg in ("param_file", "file_path"):
                    inner_node = kw.value
                    break
            return _extract_yaml_refs_from_expr(inner_node, arg_defaults, yaml_vars)
        found: List[str] = []
        for sub in ast.walk(expr):
            s = _str_const(sub)
            if s and s.endswith((".yaml", ".yml")):
                found.append(s)
        return found, False
    if isinstance(expr, (ast.List, ast.Tuple)):
        files_all: List[str] = []
        rew = False
        for elt in expr.elts:
            fs, r = _extract_yaml_refs_from_expr(elt, arg_defaults, yaml_vars)
            files_all.extend(fs)
            rew = rew or r
        return files_all, rew
    return [], False


def _extract_remaps_from_expr(
    expr: Optional[ast.AST],
    remap_vars: Dict[str, List[Tuple[str, str]]],
) -> List[Tuple[str, str]]:
    """Extract `(src, dst)` remappings from list literals, variables, and `a + b` list concatenation."""
    if expr is None:
        return []
    if isinstance(expr, ast.Name):
        return list(remap_vars.get(expr.id, []))
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _extract_remaps_from_expr(expr.left, remap_vars) + _extract_remaps_from_expr(expr.right, remap_vars)
    if isinstance(expr, (ast.List, ast.Tuple)):
        out: List[Tuple[str, str]] = []
        for elt in expr.elts:
            if isinstance(elt, (ast.List, ast.Tuple)) and len(elt.elts) == 2:
                s0, s1 = _str_const(elt.elts[0]), _str_const(elt.elts[1])
                if s0 and s1:
                    out.append((s0, s1))
        return out
    return []


def _extract_static_tf_frames_from_args(expr: Optional[ast.AST]) -> Set[str]:
    """Capture explicit frame strings passed to `static_transform_publisher` launch arguments."""
    frames: Set[str] = set()
    if not isinstance(expr, (ast.List, ast.Tuple)):
        return frames
    str_args = [_str_const(e) for e in expr.elts]
    vals = [s.strip().lstrip("/") for s in str_args if s and not s.startswith("-")]
    for idx, tok in enumerate(str_args):
        if tok in ("--frame-id", "--child-frame-id") and idx + 1 < len(str_args):
            nxt = str_args[idx + 1]
            if nxt:
                frames.add(nxt.strip().lstrip("/"))
    # Positional 8-arg form: [x, y, z, qx, qy, qz, qw, parent, child] or 6-arg form
    if not frames and len(vals) >= 8:
        for cand in vals[-2:]:
            if re.match(r"^[A-Za-z_][\w/-]*$", cand):
                frames.add(cand)
    return frames


def _parse_python_launch(
    path: Path,
) -> Tuple[
    List[LaunchNodeContract],
    bool,
    Set[str],
    Dict[str, str],
    Set[str],
    Set[str],
    List[Tuple[str, int]],
    Set[str],
]:
    """Parse `.launch.py` via AST (Node, ComposableNode, IncludeLaunchDescription args, static_transform_publisher)."""
    nodes: List[LaunchNodeContract] = []
    file_has_push_ns = False
    remaps: Dict[str, str] = {}
    forwarded_args: Set[str] = set()
    declared_args: Set[str] = set()
    used_configs: List[Tuple[str, int]] = []
    static_frames: Set[str] = set()
    pkg = _infer_package_name(path)

    try:
        src = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src, filename=str(path))
    except (OSError, SyntaxError):
        return nodes, file_has_push_ns, forwarded_args, remaps, declared_args, static_frames, used_configs, set()

    arg_defaults: Dict[str, List[str]] = {}
    yaml_vars: Dict[str, Tuple[List[str], bool]] = {}
    remap_vars: Dict[str, List[Tuple[str, str]]] = {}
    dynamic_declare_loop = False

    def walk_assigns_in_order(stmts: List[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                vname = stmt.targets[0].id
                yfiles, rew = _extract_yaml_refs_from_expr(stmt.value, arg_defaults, yaml_vars)
                if yfiles or rew:
                    yaml_vars[vname] = (yfiles, rew)
                rm = _extract_remaps_from_expr(stmt.value, remap_vars)
                if rm:
                    remap_vars[vname] = rm
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
                walk_assigns_in_order(stmt.body)
                if hasattr(stmt, "orelse") and stmt.orelse:
                    walk_assigns_in_order(stmt.orelse)
            elif isinstance(stmt, ast.If):
                walk_assigns_in_order(stmt.body)
                walk_assigns_in_order(stmt.orelse)
            elif isinstance(stmt, ast.Try):
                walk_assigns_in_order(stmt.body)
                for h in stmt.handlers:
                    walk_assigns_in_order(h.body)
                walk_assigns_in_order(stmt.orelse)
                walk_assigns_in_order(stmt.finalbody)

    # Pass 1: resolve direct YAML variable bindings BEFORE DeclareLaunchArgument defaults (`default_value=yaml_var`)
    walk_assigns_in_order(tree.body)

    # Detect dynamic loop declarations and resolve DeclareLaunchArgument + IncludeLaunchDescription
    for node in ast.walk(tree):
        if isinstance(node, ast.For):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and _dotted_name(sub.func).split(".")[-1] == "DeclareLaunchArgument":
                    if sub.args and not isinstance(sub.args[0], ast.Constant):
                        dynamic_declare_loop = True

        if isinstance(node, ast.Call):
            cname = _dotted_name(node.func).split(".")[-1]
            if cname == "DeclareLaunchArgument":
                arg_name = _str_const(node.args[0]) if node.args else None
                default_node: Optional[ast.AST] = node.args[1] if len(node.args) >= 2 else None
                for kw in node.keywords:
                    if kw.arg == "name":
                        arg_name = _str_const(kw.value)
                    elif kw.arg == "default_value":
                        default_node = kw.value
                if arg_name:
                    declared_args.add(arg_name)
                    d_files, _ = _extract_yaml_refs_from_expr(default_node, arg_defaults, yaml_vars)
                    if d_files:
                        arg_defaults[arg_name] = d_files

            elif cname == "IncludeLaunchDescription":
                for kw in node.keywords:
                    if kw.arg == "launch_arguments":
                        if isinstance(kw.value, ast.Call) and isinstance(kw.value.func, ast.Attribute) and kw.value.func.attr == "items":
                            if isinstance(kw.value.func.value, ast.Dict):
                                for dk in kw.value.func.value.keys:
                                    k_str = _str_const(dk)
                                    if k_str:
                                        forwarded_args.add(k_str)
                        elif isinstance(kw.value, ast.Dict):
                            for dk in kw.value.keys:
                                k_str = _str_const(dk)
                                if k_str:
                                    forwarded_args.add(k_str)
                        elif isinstance(kw.value, (ast.List, ast.Tuple)):
                            for elt in kw.value.elts:
                                if isinstance(elt, (ast.List, ast.Tuple)) and len(elt.elts) >= 1:
                                    k_str = _str_const(elt.elts[0])
                                    if k_str:
                                        forwarded_args.add(k_str)

    # Pass 2: re-evaluate chained LaunchConfiguration -> RewrittenYaml -> ParameterFile bindings using arg_defaults
    walk_assigns_in_order(tree.body)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        cname = _dotted_name(node.func).split(".")[-1]

        if cname == "LaunchConfiguration" and not dynamic_declare_loop:
            has_inline_default = len(node.args) >= 2 or any(kw.arg == "default" for kw in node.keywords)
            cfg_name = _str_const(node.args[0]) if node.args else None
            if not cfg_name:
                for kw in node.keywords:
                    if kw.arg == "variable_name":
                        cfg_name = _str_const(kw.value)
            if cfg_name and not has_inline_default:
                used_configs.append((cfg_name, node.lineno))

        elif cname in ("PushRosNamespace", "PushROSNamespace"):
            file_has_push_ns = True

        elif cname == "SetRemap":
            src_t: Optional[str] = _str_const(node.args[0]) if len(node.args) >= 1 else None
            dst_t: Optional[str] = _str_const(node.args[1]) if len(node.args) >= 2 else None
            for kw in node.keywords:
                if kw.arg == "src":
                    src_t = _str_const(kw.value)
                elif kw.arg == "dst":
                    dst_t = _str_const(kw.value)
            if src_t and dst_t:
                remaps[src_t] = dst_t

        elif cname in ("Node", "ComposableNode", "ComposableNodeContainer"):
            n_pkg = ""
            n_exec = ""
            n_name = ""
            n_ns = ""
            param_files: List[str] = []
            rewritten_yaml = False
            node_remaps: List[Tuple[str, str]] = []
            for kw in node.keywords:
                if kw.arg == "package":
                    n_pkg = _str_const(kw.value) or ""
                elif kw.arg in ("executable", "plugin") and not n_exec:
                    val = _str_const(kw.value) or ""
                    n_exec = val.split("::")[-1] if "::" in val else val
                elif kw.arg == "name":
                    n_name = _str_const(kw.value) or ""
                elif kw.arg == "namespace":
                    ns_val = _str_const(kw.value)
                    n_ns = ns_val if ns_val is not None else "<dynamic>"
                elif kw.arg == "remappings":
                    rlist = _extract_remaps_from_expr(kw.value, remap_vars)
                    for s0, s1 in rlist:
                        node_remaps.append((s0, s1))
                        remaps[s0] = s1
                elif kw.arg == "parameters":
                    pfiles, rew = _extract_yaml_refs_from_expr(kw.value, arg_defaults, yaml_vars)
                    param_files.extend(pfiles)
                    rewritten_yaml = rewritten_yaml or rew
                elif kw.arg == "arguments":
                    if n_exec == "static_transform_publisher":
                        static_frames.update(_extract_static_tf_frames_from_args(kw.value))

            if not n_pkg and pkg:
                n_pkg = pkg
            nodes.append(
                LaunchNodeContract(
                    package=n_pkg,
                    executable=n_exec,
                    node_name=n_name,
                    namespace=n_ns,
                    param_files=tuple(param_files),
                    remappings=tuple(node_remaps),
                    rewritten_yaml=rewritten_yaml,
                    file_path=str(path),
                    line=node.lineno,
                )
            )

    return nodes, file_has_push_ns, forwarded_args, remaps, declared_args, static_frames, used_configs, {pkg} if pkg else set()


def _parse_yaml_or_xml_launch(
    path: Path,
) -> Tuple[List[LaunchNodeContract], bool, Set[str], Dict[str, str], Set[str], Set[str]]:
    """Parse ROS 2 XML or YAML launch files once (nodes, namespace, remaps, args, forwarded args)."""
    nodes: List[LaunchNodeContract] = []
    file_has_push_ns = False
    remaps: Dict[str, str] = {}
    forwarded_args: Set[str] = set()
    static_frames: Set[str] = set()
    declared_args: Set[str] = set()
    pkg = _infer_package_name(path)

    if path.suffix.lower() == ".xml":
        try:
            raw_txt = path.read_text(encoding="utf-8", errors="replace")
            if re.search(r"<!(?:DOCTYPE|ENTITY)\b", raw_txt, re.IGNORECASE):
                return nodes, file_has_push_ns, forwarded_args, remaps, declared_args, static_frames
            root = ET.fromstring(raw_txt)
        except (OSError, ET.ParseError):
            return nodes, file_has_push_ns, forwarded_args, remaps, declared_args, static_frames
        for elem in root.iter():
            tag = elem.tag.split("}")[-1].lower()
            if tag == "arg" and elem.attrib.get("name"):
                # Inside <include><arg name="..." value="..."/> vs top-level <arg name="..."/>
                if "value" in elem.attrib:
                    forwarded_args.add(elem.attrib["name"].strip())
                else:
                    declared_args.add(elem.attrib["name"].strip())
            elif tag in ("push-ros-namespace", "push_ros_namespace"):
                file_has_push_ns = True
            elif tag in ("set-remap", "set_remap", "remap"):
                f_val = elem.attrib.get("from", "").strip()
                t_val = elem.attrib.get("to", "").strip()
                if f_val and t_val and "$" not in f_val and "$" not in t_val:
                    remaps[f_val] = t_val
            elif tag in ("node", "node_container", "composable_node"):
                n_pkg = elem.attrib.get("pkg", "") or pkg
                n_exec = elem.attrib.get("exec", elem.attrib.get("plugin", ""))
                n_name = elem.attrib.get("name", "")
                n_ns = elem.attrib.get("namespace", "")
                pfiles: List[str] = []
                n_remaps: List[Tuple[str, str]] = []
                for sub in elem:
                    st = sub.tag.split("}")[-1].lower()
                    if st == "param" and sub.attrib.get("from", "").endswith((".yaml", ".yml")):
                        pfiles.append(sub.attrib["from"])
                    elif st == "remap":
                        fr, to = sub.attrib.get("from", ""), sub.attrib.get("to", "")
                        if fr and to:
                            n_remaps.append((fr, to))
                nodes.append(
                    LaunchNodeContract(
                        package=n_pkg,
                        executable=n_exec,
                        node_name=n_name,
                        namespace=n_ns,
                        param_files=tuple(pfiles),
                        remappings=tuple(n_remaps),
                        file_path=str(path),
                        line=1,
                    )
                )
        return nodes, file_has_push_ns, forwarded_args, remaps, declared_args, static_frames

    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, yaml.YAMLError):
        return nodes, file_has_push_ns, forwarded_args, remaps, declared_args, static_frames
    if not isinstance(doc, dict) or not isinstance(doc.get("launch"), list):
        return nodes, file_has_push_ns, forwarded_args, remaps, declared_args, static_frames

    def walk_launch_actions(actions: list) -> None:
        nonlocal file_has_push_ns
        for item in actions:
            if not isinstance(item, dict):
                continue
            if "arg" in item and isinstance(item["arg"], dict):
                aname = str(item["arg"].get("name", "")).strip()
                if aname:
                    declared_args.add(aname)
            if "include" in item and isinstance(item["include"], dict):
                for ia in item["include"].get("arg", []) or []:
                    if isinstance(ia, dict) and ia.get("name"):
                        forwarded_args.add(str(ia["name"]).strip())
            if "push_ros_namespace" in item or "push-ros-namespace" in item:
                file_has_push_ns = True
            if "set_remap" in item and isinstance(item["set_remap"], dict):
                fr = str(item["set_remap"].get("from", ""))
                to = str(item["set_remap"].get("to", ""))
                if fr and to and "$" not in fr and "$" not in to:
                    remaps[fr] = to
            if "group" in item:
                grp = item["group"]
                if isinstance(grp, list):
                    walk_launch_actions(grp)
                elif isinstance(grp, dict) and isinstance(grp.get("children"), list):
                    walk_launch_actions(grp["children"])
            for node_key in ("node", "node_container", "load_composable_node"):
                if node_key in item and isinstance(item[node_key], dict):
                    nd = item[node_key]
                    pfiles: List[str] = []
                    for p in nd.get("param", []) or []:
                        if isinstance(p, dict) and isinstance(p.get("from"), str) and p["from"].endswith((".yaml", ".yml")):
                            pfiles.append(p["from"])
                    n_remaps: List[Tuple[str, str]] = []
                    for r in nd.get("remap", []) or []:
                        if isinstance(r, dict) and "from" in r and "to" in r:
                            n_remaps.append((str(r["from"]), str(r["to"])))
                    nodes.append(
                        LaunchNodeContract(
                            package=str(nd.get("pkg", "")) or pkg,
                            executable=str(nd.get("exec", nd.get("plugin", ""))),
                            node_name=str(nd.get("name", "")),
                            namespace=str(nd.get("namespace", "")),
                            param_files=tuple(pfiles),
                            remappings=tuple(n_remaps),
                            file_path=str(path),
                            line=1,
                        )
                    )

    walk_launch_actions(doc["launch"])
    return nodes, file_has_push_ns, forwarded_args, remaps, declared_args, static_frames


def _classify_cpp_param_type(t_raw: str) -> str:
    clean = re.sub(r"\b(?:const|std::)\b", "", t_raw).strip()
    if "<" in clean or "vector" in clean or "array" in clean:
        return "unknown"
    if re.search(r"\b(?:double|float|float64_t|float32_t)\b", clean):
        return "double"
    if re.search(r"\b(?:int|int64_t|int32_t|int16_t|int8_t|uint64_t|uint32_t|long|short)\b", clean):
        return "int"
    if re.search(r"\bbool\b", clean):
        return "bool"
    if re.search(r"\bstring\b", clean):
        return "string"
    return "unknown"


def _walk_ts(root: Node) -> Iterable[Node]:
    stack: List[Node] = [root]
    while stack:
        cur = stack.pop()
        yield cur
        for ch in reversed(cur.children):
            stack.append(ch)


def _node_text(node: Optional[Node], src_bytes: bytes) -> str:
    if node is None:
        return ""
    return src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _extract_declared_params(
    cpp_files: Iterable[Path],
    py_files: Iterable[Path],
    yaml_files: Iterable[Path],
) -> Dict[Tuple[str, str], List[DeclaredParamSpec]]:
    """Extract package-scoped parameter types from C++ (tree-sitter-cpp), rclpy AST, and generate_parameter_library YAMLs."""
    params: Dict[Tuple[str, str], List[DeclaredParamSpec]] = {}
    parser = Parser(_CPP_LANGUAGE)

    # 1) C++ AST: declare_parameter<T>, declare_parameter_if_not_declared, get_or_declare_parameter
    for cf in cpp_files:
        try:
            raw_lines = cf.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        clean_src = "\n".join(strip_cpp_comments(raw_lines))
        src_bytes = clean_src.encode("utf-8", errors="replace")
        pkg = _infer_package_name(cf)
        tree = parser.parse(src_bytes)

        for node in _walk_ts(tree.root_node):
            if node.type != "call_expression":
                continue
            fn_node = node.child_by_field_name("function")
            fn_txt = _node_text(fn_node, src_bytes)
            m_fn = re.search(
                r"(?:^|::|\.|->)\s*(declare_parameter_if_not_declared|get_or_declare_parameter|declare_parameter)\s*(?:<|$)",
                fn_txt,
            )
            if not m_fn:
                continue
            fn_leaf = m_fn.group(1)

            arg_list = None
            for ch in node.children:
                if ch.type == "argument_list":
                    arg_list = ch
                    break
            args = [c for c in (arg_list.children if arg_list else []) if c.type not in ("(", ")", ",")]
            if not args:
                continue

            # Extract template <T> type if present
            ptype = "unknown"
            for sub in _walk_ts(fn_node) if fn_node else []:
                if sub.type == "template_argument_list":
                    t_raw = _node_text(sub, src_bytes).strip()[1:-1].lower()
                    ptype = _classify_cpp_param_type(t_raw)
                    break

            name_idx = 1 if fn_leaf == "declare_parameter_if_not_declared" and len(args) >= 2 else 0
            name_raw = _node_text(args[name_idx], src_bytes).strip()
            if not (name_raw.startswith('"') and name_raw.endswith('"') and len(name_raw) >= 2):
                continue
            pname = name_raw[1:-1]

            if ptype == "unknown" and len(args) > name_idx + 1:
                def_raw = _node_text(args[name_idx + 1], src_bytes).strip()
                if def_raw in ("true", "false"):
                    ptype = "bool"
                elif re.match(r"^-?\d+\.\d+[fF]?$", def_raw):
                    ptype = "double"
                elif re.match(r"^-?\d+$", def_raw):
                    ptype = "int"

            if ptype == "unknown":
                continue
            ln = node.start_point[0] + 1
            params.setdefault((pkg, pname), []).append(
                DeclaredParamSpec(name=pname, param_type=ptype, file_path=str(cf), line=ln, package_name=pkg)
            )

    # 2) rclpy AST `declare_parameter("name", default)`
    for pf in py_files:
        try:
            tree = ast.parse(pf.read_text(encoding="utf-8", errors="replace"), filename=str(pf))
        except (OSError, SyntaxError):
            continue
        pkg = _infer_package_name(pf)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _dotted_name(node.func).split(".")[-1] == "declare_parameter":
                if len(node.args) >= 2 and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    pname = node.args[0].value
                    dv = node.args[1]
                    ptype = "unknown"
                    if isinstance(dv, ast.Constant):
                        if isinstance(dv.value, bool):
                            ptype = "bool"
                        elif isinstance(dv.value, float):
                            ptype = "double"
                        elif isinstance(dv.value, int):
                            ptype = "int"
                        elif isinstance(dv.value, str):
                            ptype = "string"
                    if ptype != "unknown":
                        params.setdefault((pkg, pname), []).append(
                            DeclaredParamSpec(name=pname, param_type=ptype, file_path=str(pf), line=node.lineno, package_name=pkg)
                        )

    # 3) PickNik `generate_parameter_library` YAML schema files (non-`ros__parameters` YAML schemas with `{type: ...}`)
    def walk_gpl(obj: Any, pkg: str, path: Path, prefix: str = "") -> None:
        if not isinstance(obj, dict):
            return
        if "type" in obj and isinstance(obj["type"], str) and "ros__parameters" not in obj:
            raw_t = obj["type"].strip().lower()
            mapped = {"double": "double", "int": "int", "bool": "bool", "string": "string"}.get(raw_t, "")
            if mapped and prefix:
                params.setdefault((pkg, prefix), []).append(
                    DeclaredParamSpec(name=prefix, param_type=mapped, file_path=str(path), line=1, package_name=pkg)
                )
            return
        for k, v in obj.items():
            if k == "ros__parameters":
                return
            full = f"{prefix}.{k}" if prefix else str(k)
            walk_gpl(v, pkg, path, full)

    for yf in yaml_files:
        try:
            raw = yf.read_text(encoding="utf-8", errors="replace")
            if "ros__parameters" in raw or "launch:" in raw:
                continue
            doc = yaml.safe_load(raw)
        except (OSError, yaml.YAMLError):
            continue
        if isinstance(doc, dict):
            pkg = _infer_package_name(yf)
            # generate_parameter_library top-level namespace wraps package parameters
            for _ns_k, ns_body in doc.items():
                if isinstance(ns_body, dict):
                    walk_gpl(ns_body, pkg, yf, "")

    return params


def _find_yaml_line(lines: List[str], key: str, value: Optional[str] = None, start_after_key: Optional[str] = None) -> int:
    in_block = start_after_key is None
    for idx, line in enumerate(lines, 1):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        if start_after_key and not in_block:
            if stripped.startswith(f"{start_after_key}:"):
                in_block = True
            continue
        if key in line and (value is None or value in line):
            return idx
    if start_after_key is not None:
        return _find_yaml_line(lines, key, value, None)
    return 1


def _walk_yaml_param_blocks(obj: Any, parent_key: str = "") -> Iterable[Tuple[str, Dict[str, Any]]]:
    if not isinstance(obj, dict):
        return
    for k, v in obj.items():
        ks = str(k)
        if k == "ros__parameters" and isinstance(v, dict):
            yield parent_key, v
        elif isinstance(v, dict):
            yield from _walk_yaml_param_blocks(v, ks)


def _flatten_dict(d: Dict[str, Any], pref: str) -> Iterable[Tuple[str, Any]]:
    for k, v in d.items():
        full = f"{pref}.{k}" if pref else str(k)
        if isinstance(v, dict):
            yield from _flatten_dict(v, full)
        else:
            yield (full, v)


def _top_level_yaml_nodes(doc: Dict[str, Any]) -> Set[str]:
    """Return node namespace keys (supporting `/**` and `/**/node_name`) present in a ROS 2 YAML."""
    names: Set[str] = set()
    for k, v in doc.items():
        ks = str(k)
        if ks in ("/**", "/*"):
            names.add("/**")
            if isinstance(v, dict):
                for sub_k, sub_v in v.items():
                    if sub_k != "ros__parameters" and isinstance(sub_v, dict):
                        names.add(str(sub_k).lstrip("/"))
        elif isinstance(v, dict):
            if "ros__parameters" in v:
                cleaned = ks.lstrip("/")
                if cleaned.startswith("**/"):
                    cleaned = cleaned[3:]
                names.add(cleaned)
            else:
                names.update(_top_level_yaml_nodes(v))
    return names


def _resolve_param_yaml_path(pfile: str, candidates: List[Path], launch_pkg: str) -> Optional[Path]:
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]
    p_norm = pfile.replace("\\", "/").lstrip("/")
    by_suffix = [c for c in candidates if c.as_posix().endswith(p_norm)]
    if len(by_suffix) == 1:
        return by_suffix[0]
    if launch_pkg:
        by_pkg = [c for c in candidates if _infer_package_name(c) == launch_pkg]
        if len(by_pkg) == 1:
            return by_pkg[0]
    return None


def _check_ros2_control_block(
    *,
    yf: Path,
    raw_lines: List[str],
    ctrl_key: str,
    params: Dict[str, Any],
    urdf: URDFTopology,
    is_cm_registered_ctrl: bool,
    is_pkg_external: bool = False,
) -> List[ContractFinding]:
    """Verify controller YAML joints, omitted `<ros2_control>` tags, and command/state/gpio interfaces."""
    findings: List[ContractFinding] = []
    if not urdf.ros2_control_joints and not urdf.joints:
        return findings

    joint_names: List[str] = []
    for k in ("joints", "left_wheel_names", "right_wheel_names"):
        v = params.get(k)
        if isinstance(v, list):
            for elt in v:
                if isinstance(elt, str) and "$" not in elt and "<" not in elt:
                    cj = _clean_substituted_id(elt)
                    if cj:
                        joint_names.append(cj)

    if not joint_names:
        return findings

    req_cmd: List[str] = []
    cmd_val = params.get("command_interfaces")
    if isinstance(cmd_val, list):
        req_cmd.extend(str(x) for x in cmd_val if isinstance(x, str) and "$" not in x and "<" not in x)
    iface_single = params.get("interface_name")
    if isinstance(iface_single, str) and "$" not in iface_single and "<" not in iface_single:
        req_cmd.append(iface_single)

    req_state: List[str] = []
    st_val = params.get("state_interfaces")
    if isinstance(st_val, list):
        req_state.extend(str(x) for x in st_val if isinstance(x, str) and "$" not in x and "<" not in x)

    looks_ros2_ctrl = bool(req_cmd or req_state or is_cm_registered_ctrl)

    for cj in joint_names:
        # Catch joint defined in <robot><joint> that was omitted from <ros2_control>
        if (
            looks_ros2_ctrl
            and urdf.ros2_control_joints
            and not is_pkg_external
            and cj in urdf.joints
            and cj not in urdf.ros2_control_joints
        ):
            findings.append(
                ContractFinding(
                    rule_id="PRO-RC001",
                    severity=Severity.CRITICAL,
                    domain=ContractDomain.ROS2_CONTROL,
                    file_path=str(yf),
                    line=_find_yaml_line(raw_lines, cj, start_after_key=ctrl_key),
                    message=(
                        f"Controller `{ctrl_key}` claims joint `{cj}`, which exists in URDF `<joint>` "
                        "but is missing from `<ros2_control>`."
                    ),
                    suggestion=f"Add `<joint name=\"{cj}\">` with command/state interfaces inside `<ros2_control>`.",
                    compliance_clauses=_CONTRACT_COMPLIANCE_CLAUSES,
                )
            )
            continue

        if cj not in urdf.ros2_control_joints:
            continue

        exported_cmd = urdf.ros2_control_command_interfaces.get(cj, set())
        if exported_cmd and req_cmd:
            for iface in req_cmd:
                if iface not in exported_cmd:
                    findings.append(
                        ContractFinding(
                            rule_id="PRO-RC001",
                            severity=Severity.CRITICAL,
                            domain=ContractDomain.ROS2_CONTROL,
                            file_path=str(yf),
                            line=_find_yaml_line(raw_lines, iface, start_after_key=ctrl_key),
                            message=(
                                f"ros2_control command interface mismatch in `{ctrl_key}`: controller requests "
                                f"`{cj}/{iface}`, but URDF `<ros2_control>` exports {sorted(exported_cmd)}."
                            ),
                            suggestion=(
                                f"Export `<command_interface name=\"{iface}\"/>` for `{cj}` in `<ros2_control>` "
                                f"or switch controller YAML to one of {sorted(exported_cmd)}."
                            ),
                            compliance_clauses=_CONTRACT_COMPLIANCE_CLAUSES,
                        )
                    )

        exported_state = urdf.ros2_control_state_interfaces.get(cj, set())
        if exported_state and req_state:
            for iface in req_state:
                if iface not in exported_state:
                    findings.append(
                        ContractFinding(
                            rule_id="PRO-RC001",
                            severity=Severity.HIGH,
                            domain=ContractDomain.ROS2_CONTROL,
                            file_path=str(yf),
                            line=_find_yaml_line(raw_lines, iface, start_after_key=ctrl_key),
                            message=(
                                f"ros2_control state interface mismatch in `{ctrl_key}`: controller requests "
                                f"`{cj}/{iface}`, but URDF `<ros2_control>` exports {sorted(exported_state)}."
                            ),
                            suggestion=(
                                f"Export `<state_interface name=\"{iface}\"/>` for `{cj}` in `<ros2_control>` "
                                f"or remove `{iface}` from `state_interfaces`."
                            ),
                            compliance_clauses=_CONTRACT_COMPLIANCE_CLAUSES,
                        )
                    )

    # Also verify <gpio> interfaces if configured under ros2_control
    gpio_name = params.get("gpio_name") or params.get("gpio")
    if isinstance(gpio_name, str) and gpio_name in urdf.ros2_control_gpio_interfaces:
        exported_gpio = urdf.ros2_control_gpio_interfaces[gpio_name]
        for iface in req_cmd + req_state:
            if exported_gpio and iface not in exported_gpio:
                findings.append(
                    ContractFinding(
                        rule_id="PRO-RC001",
                        severity=Severity.HIGH,
                        domain=ContractDomain.ROS2_CONTROL,
                        file_path=str(yf),
                        line=_find_yaml_line(raw_lines, iface, start_after_key=ctrl_key),
                        message=(
                            f"ros2_control GPIO interface mismatch in `{ctrl_key}`: `{gpio_name}/{iface}` "
                            f"not exported by `<gpio name=\"{gpio_name}\">` ({sorted(exported_gpio)})."
                        ),
                        suggestion=f"Add `<command_interface name=\"{iface}\"/>` or `<state_interface name=\"{iface}\"/>` to `<gpio>`.",
                        compliance_clauses=_CONTRACT_COMPLIANCE_CLAUSES,
                    )
                )

    return findings


def verify_launch_yaml_contracts(
    launch_files: Iterable[Path],
    yaml_files: Iterable[Path],
    cpp_files: Iterable[Path],
    py_files: Iterable[Path],
    endpoints: Iterable[EndpointContract],
    urdf: URDFTopology,
    warnings_out: Optional[List[str]] = None,
) -> Tuple[List[ContractFinding], int, Dict[str, str]]:
    """Cross-check Launch, YAMLs, URDF/Xacro, `<ros2_control>`, remaps, and node parameters."""
    findings: List[ContractFinding] = []
    all_nodes: List[LaunchNodeContract] = []
    global_remaps: Dict[str, str] = {}
    forwarded_args_global: Set[str] = set()
    static_tf_frames: Set[str] = set()
    namespaced_launch_pkgs: Set[str] = set()
    namespaced_launch_files: Set[str] = set()
    pending_py_configs: List[Tuple[Path, List[Tuple[str, int]], Set[str]]] = []

    yaml_list = list(yaml_files)
    yaml_by_name: Dict[str, List[Path]] = {}
    launch_yaml_paths: Set[Path] = set()
    for yf in yaml_list:
        yaml_by_name.setdefault(yf.name, []).append(yf)
        if yf.name.endswith((".launch.yaml", ".launch.yml")) or yf.parent.name.lower() == "launch":
            launch_yaml_paths.add(yf)

    parsed_launch_set: Set[Path] = set()
    for lf in launch_files:
        res_p = lf.resolve()
        if res_p in parsed_launch_set:
            continue
        parsed_launch_set.add(res_p)
        l_pkg = _infer_package_name(lf)
        if lf.suffix == ".py":
            nds, has_push, fwd, rmaps, decls, st_frames, used_cfgs, _ = _parse_python_launch(lf)
            all_nodes.extend(nds)
            forwarded_args_global.update(fwd)
            global_remaps.update(rmaps)
            static_tf_frames.update(st_frames)
            pending_py_configs.append((lf, used_cfgs, decls))
            is_namespaced_file = has_push or any(bool(n.namespace) for n in nds)
        else:
            nds, has_push, fwd, rmaps, _decls, st_frames = _parse_yaml_or_xml_launch(lf)
            all_nodes.extend(nds)
            forwarded_args_global.update(fwd)
            global_remaps.update(rmaps)
            static_tf_frames.update(st_frames)
            is_namespaced_file = has_push or any(bool(n.namespace) for n in nds)

        if is_namespaced_file:
            namespaced_launch_files.add(str(lf))
            if l_pkg:
                namespaced_launch_pkgs.add(l_pkg)
            for nd in nds:
                if nd.package:
                    namespaced_launch_pkgs.add(nd.package)

    # Parse any YAML files in `launch/` folders not already covered in `launch_files`
    for lyf in sorted(launch_yaml_paths):
        if lyf.resolve() in parsed_launch_set:
            continue
        parsed_launch_set.add(lyf.resolve())
        nds, has_push, fwd, rmaps, _decls, st_frames = _parse_yaml_or_xml_launch(lyf)
        all_nodes.extend(nds)
        forwarded_args_global.update(fwd)
        global_remaps.update(rmaps)
        static_tf_frames.update(st_frames)
        if has_push or any(bool(n.namespace) for n in nds):
            namespaced_launch_files.add(str(lyf))
            for nd in nds:
                if nd.package:
                    namespaced_launch_pkgs.add(nd.package)

    # Evaluate PRO-LC001 AFTER collecting IncludeLaunchDescription forwarded_args across workspace
    for lf_path, used_cfgs, decls in pending_py_configs:
        seen_undecl: Set[str] = set()
        for cfg_name, lineno in used_cfgs:
            if (
                cfg_name not in decls
                and cfg_name not in forwarded_args_global
                and cfg_name not in seen_undecl
            ):
                seen_undecl.add(cfg_name)
                findings.append(
                    ContractFinding(
                        rule_id="PRO-LC001",
                        severity=Severity.HIGH,
                        domain=ContractDomain.LAUNCH_YAML,
                        file_path=str(lf_path),
                        line=lineno,
                        message=(
                            f"Launch file reads `LaunchConfiguration('{cfg_name}')` without declaring "
                            f"`DeclareLaunchArgument('{cfg_name}', ...)` or receiving it from a parent IncludeLaunchDescription."
                        ),
                        suggestion=f"Add `DeclareLaunchArgument('{cfg_name}', default_value=...)` or pass it explicitly.",
                        compliance_clauses=_CONTRACT_COMPLIANCE_CLAUSES,
                    )
                )

    # Collect all launched node target names across workspace so multi-node stack bundles (nav2_params.yaml) validate included launches too
    def node_target_names(nd: LaunchNodeContract) -> Set[str]:
        tns: Set[str] = set()
        if nd.node_name and "$" not in nd.node_name and nd.node_name != "<dynamic>":
            tns.add(nd.node_name.lstrip("/"))
            if nd.namespace and nd.namespace != "<dynamic>":
                ns_clean = nd.namespace.strip("/")
                if ns_clean:
                    tns.add(f"{ns_clean}/{nd.node_name.lstrip('/')}")
        if nd.executable:
            tns.add(nd.executable)
        return tns

    all_workspace_targets: Set[str] = set()
    for _nd in all_nodes:
        all_workspace_targets.update(node_target_names(_nd))

    # Count how many distinct launched nodes match keys inside each resolved YAML file
    resolved_yaml_cache: Dict[Tuple[str, str], Optional[Tuple[Path, Set[str]]]] = {}
    matched_nodes_per_yaml: Dict[Path, int] = {}
    for _nd in all_nodes:
        if not _nd.node_name or "$" in _nd.node_name or _nd.node_name == "<dynamic>":
            continue
        _lpkg = _infer_package_name(Path(_nd.file_path)) if _nd.file_path else _nd.package
        _targets = node_target_names(_nd)
        for _pf in _nd.param_files:
            if "$" in _pf or "<" in _pf:
                continue
            _ck = (_pf, _lpkg)
            if _ck not in resolved_yaml_cache:
                _yp = _resolve_param_yaml_path(_pf, yaml_by_name.get(Path(_pf).name, []), _lpkg)
                if _yp is None:
                    resolved_yaml_cache[_ck] = None
                else:
                    try:
                        _rtxt = _yp.read_text(encoding="utf-8", errors="replace")
                        if "<xacro:" in _rtxt or "<?xml" in _rtxt:
                            resolved_yaml_cache[_ck] = None
                        else:
                            _doc = yaml.safe_load(_rtxt)
                            resolved_yaml_cache[_ck] = (
                                (_yp, _top_level_yaml_nodes(_doc)) if isinstance(_doc, dict) else None
                            )
                    except (OSError, yaml.YAMLError):
                        resolved_yaml_cache[_ck] = None
            cached = resolved_yaml_cache[_ck]
            if cached is not None:
                _yp, _nkeys = cached
                if _nkeys and (_nkeys & _targets):
                    matched_nodes_per_yaml[_yp] = matched_nodes_per_yaml.get(_yp, 0) + 1

    # 1) Launch node `name=` vs YAML `ros__parameters` node key check (PRO-LC002)
    for nd in all_nodes:
        if not nd.node_name or "$" in nd.node_name or nd.node_name == "<dynamic>":
            continue
        launch_pkg = _infer_package_name(Path(nd.file_path)) if nd.file_path else nd.package
        for pfile in nd.param_files:
            if "$" in pfile or "<" in pfile:
                continue
            fname = Path(pfile).name
            cached = resolved_yaml_cache.get((pfile, launch_pkg))
            if cached is None:
                continue
            ypath, node_keys = cached
            if not node_keys or "/**" in node_keys:
                continue

            # Exempt multi-node component_container hosts or shared stack YAML bundles where >=2 launched nodes already match
            is_container_bundle = bool(
                len(node_keys) >= 4
                and nd.executable
                and "component_container" in nd.executable
                and (node_keys & all_workspace_targets)
            )
            is_shared_stack_bundle = len(node_keys) >= 4 and matched_nodes_per_yaml.get(ypath, 0) >= 2
            if is_container_bundle or is_shared_stack_bundle:
                continue

            if not (node_keys & node_target_names(nd)):
                findings.append(
                    ContractFinding(
                        rule_id="PRO-LC002",
                        severity=Severity.HIGH,
                        domain=ContractDomain.LAUNCH_YAML,
                        file_path=nd.file_path,
                        line=nd.line,
                        peer_location=str(ypath),
                        message=(
                            f"Launch node `{nd.node_name}` (`{nd.executable or nd.package}`) loads `{fname}`, "
                            f"whose YAML root keys are {sorted(node_keys)} (no matching `{nd.node_name}` or `/**`). "
                            "ROS 2 will silently ignore all parameters in this file."
                        ),
                        suggestion=f"Align the top-level YAML key with `{nd.node_name}` or wrap under `/**`.",
                        compliance_clauses=_CONTRACT_COMPLIANCE_CLAUSES,
                    )
                )

    # 2) YAML parameter type, URDF frame/joint, and `<ros2_control>` interface checks
    declared_params = _extract_declared_params(cpp_files, py_files, yaml_list)
    allowed_frames = urdf.links | STANDARD_ROS_FRAMES | static_tf_frames
    known_joints = urdf.joints | urdf.ros2_control_joints
    if urdf.external_xacro_packages and warnings_out is not None:
        warnings_out.append(
            f"External $(find ...) Xacro references in package(s) {sorted(urdf.external_xacro_packages)}: "
            "URDF link/joint checks suspended only for those package(s) (PRO-LC003)."
        )
    elif urdf.has_external_xacro_includes and warnings_out is not None:
        warnings_out.append(
            "URDF/Xacro references external $(find ...) packages outside workspace; external link/joint checks suspended to prevent false positives (PRO-LC003)."
        )

    # Track registered controller_manager controller names cleanly
    cm_registered: Set[str] = set()
    for yf in yaml_list:
        if yf in launch_yaml_paths:
            continue
        try:
            for doc in yaml.safe_load_all(yf.read_text(encoding="utf-8", errors="replace")):
                if isinstance(doc, dict) and isinstance(doc.get("controller_manager"), dict):
                    cm_p = doc["controller_manager"].get("ros__parameters", {})
                    if isinstance(cm_p, dict):
                        for ck, cv in cm_p.items():
                            if isinstance(cv, dict) and isinstance(cv.get("type"), str):
                                cm_registered.add(str(ck))
        except (OSError, yaml.YAMLError):
            continue

    for yf in yaml_list:
        if yf in launch_yaml_paths or ".github" in str(yf) or ".pre-commit" in str(yf):
            continue
        yf_pkg = _infer_package_name(yf)
        pkg_frames = urdf.links_by_package.get(yf_pkg, set()) | STANDARD_ROS_FRAMES | static_tf_frames
        using_workspace_fallback = len(urdf.links_by_package.get(yf_pkg, set())) < 2
        effective_frames = pkg_frames if not using_workspace_fallback else allowed_frames
        if using_workspace_fallback:
            # Workspace-wide frames come from sibling *_description packages; inherit their external Xacro state
            is_pkg_external = bool(urdf.external_xacro_packages)
        else:
            is_pkg_external = yf_pkg in urdf.external_xacro_packages
        can_check_frames = urdf.has_urdf and not is_pkg_external and len(urdf.links) >= 2
        can_check_joints = urdf.has_urdf and not is_pkg_external and len(known_joints) >= 2
        try:
            raw = yf.read_text(encoding="utf-8", errors="replace")
            raw_lines = raw.splitlines()
            docs = list(yaml.safe_load_all(raw))
        except yaml.constructor.ConstructorError as exc:
            if warnings_out is not None:
                warnings_out.append(f"Skipped YAML with custom tag in {yf.name}: {exc}")
            continue
        except (OSError, yaml.YAMLError):
            continue

        for doc in docs:
            if not isinstance(doc, dict):
                continue

            for ctrl_key, params_dict in _walk_yaml_param_blocks(doc):
                findings.extend(
                    _check_ros2_control_block(
                        yf=yf,
                        raw_lines=raw_lines,
                        ctrl_key=ctrl_key,
                        params=params_dict,
                        urdf=urdf,
                        is_cm_registered_ctrl=ctrl_key in cm_registered,
                        is_pkg_external=is_pkg_external,
                    )
                )

                for key_path, val in _flatten_dict(params_dict, ""):
                    leaf = key_path.split(".")[-1]
                    leaf_l = leaf.lower()

                    # Package-scoped PRO-LC004 lookup (falls back to unscoped only when no pkg metadata exists)
                    specs = declared_params.get((yf_pkg, key_path)) or declared_params.get(("", key_path))
                    if specs and val is not None:
                        declared_types = {d.param_type for d in specs}
                        if len(declared_types) == 1:
                            dtype = next(iter(declared_types))
                            dloc = specs[0]
                            line_no = _find_yaml_line(raw_lines, leaf, str(val), start_after_key=ctrl_key or None)
                            if dtype == "double" and isinstance(val, int) and not isinstance(val, bool):
                                findings.append(
                                    ContractFinding(
                                        rule_id="PRO-LC004",
                                        severity=Severity.HIGH,
                                        domain=ContractDomain.PARAMETER_TYPE,
                                        file_path=str(yf),
                                        line=line_no,
                                        peer_location=f"{dloc.file_path}:{dloc.line}",
                                        message=(
                                            f"Parameter type mismatch: YAML `{key_path}: {val}` parses as integer, "
                                            f"but `{Path(dloc.file_path).name}:{dloc.line}` declares `double`."
                                        ),
                                        suggestion=f"Write `{val}.0` as a YAML floating-point literal.",
                                        compliance_clauses=_CONTRACT_COMPLIANCE_CLAUSES,
                                    )
                                )
                            elif dtype == "int" and isinstance(val, float):
                                findings.append(
                                    ContractFinding(
                                        rule_id="PRO-LC004",
                                        severity=Severity.HIGH,
                                        domain=ContractDomain.PARAMETER_TYPE,
                                        file_path=str(yf),
                                        line=line_no,
                                        peer_location=f"{dloc.file_path}:{dloc.line}",
                                        message=(
                                            f"Parameter type mismatch: YAML `{key_path}: {val}` parses as float, "
                                            f"but `{Path(dloc.file_path).name}:{dloc.line}` declares `int`."
                                        ),
                                        suggestion=f"Use an integer literal (e.g. `{int(val)}`).",
                                        compliance_clauses=_CONTRACT_COMPLIANCE_CLAUSES,
                                    )
                                )
                            elif dtype == "bool" and not isinstance(val, bool):
                                findings.append(
                                    ContractFinding(
                                        rule_id="PRO-LC004",
                                        severity=Severity.HIGH,
                                        domain=ContractDomain.PARAMETER_TYPE,
                                        file_path=str(yf),
                                        line=line_no,
                                        peer_location=f"{dloc.file_path}:{dloc.line}",
                                        message=(
                                            f"Parameter type mismatch: YAML `{key_path}: {val!r}` is not a boolean, "
                                            f"but `{Path(dloc.file_path).name}:{dloc.line}` declares `bool`."
                                        ),
                                        suggestion="Use YAML boolean `true` or `false`.",
                                        compliance_clauses=_CONTRACT_COMPLIANCE_CLAUSES,
                                    )
                                )
                            elif dtype == "string" and isinstance(val, bool):
                                findings.append(
                                    ContractFinding(
                                        rule_id="PRO-LC004",
                                        severity=Severity.HIGH,
                                        domain=ContractDomain.PARAMETER_TYPE,
                                        file_path=str(yf),
                                        line=line_no,
                                        peer_location=f"{dloc.file_path}:{dloc.line}",
                                        message=(
                                            f"Parameter type mismatch: YAML `{key_path}` parsed as boolean ({val!r}), "
                                            f"but `{Path(dloc.file_path).name}:{dloc.line}` declares `string`."
                                        ),
                                        suggestion="Quote the string literal in YAML (`\"on\"` / `\"yes\"`).",
                                        compliance_clauses=_CONTRACT_COMPLIANCE_CLAUSES,
                                    )
                                )

                    if can_check_frames and isinstance(val, str) and leaf_l in _FRAME_YAML_KEYS:
                        if "$" in val or "<" in val:
                            continue
                        clean = _clean_substituted_id(val)
                        if clean and clean not in effective_frames and len(clean) >= 3:
                            matches = difflib.get_close_matches(clean, sorted(effective_frames), n=1, cutoff=0.65)
                            hint = f" Did you mean `{matches[0]}`?" if matches else ""
                            findings.append(
                                ContractFinding(
                                    rule_id="PRO-LC003",
                                    severity=Severity.HIGH if matches else Severity.MEDIUM,
                                    domain=ContractDomain.URDF_CONTRACT,
                                    file_path=str(yf),
                                    line=_find_yaml_line(raw_lines, leaf, val, start_after_key=ctrl_key or None),
                                    message=f"YAML frame `{key_path}: '{val}'` does not exist in workspace URDF/Xacro links.{hint}",
                                    suggestion="Align parameter frame name with URDF `<link name=...>`.",
                                    compliance_clauses=_CONTRACT_COMPLIANCE_CLAUSES,
                                )
                            )

                    if can_check_joints and (leaf_l in _JOINT_LIST_KEYS or leaf_l in _JOINT_SCALAR_KEYS):
                        jvals = val if isinstance(val, list) else ([val] if isinstance(val, str) else [])
                        for jraw in jvals:
                            if not isinstance(jraw, str) or "$" in jraw or "<" in jraw:
                                continue
                            clean_j = _clean_substituted_id(jraw)
                            if clean_j and clean_j not in known_joints:
                                matches = difflib.get_close_matches(clean_j, sorted(known_joints), n=1, cutoff=0.65)
                                hint = f" Did you mean `{matches[0]}`?" if matches else ""
                                findings.append(
                                    ContractFinding(
                                        rule_id="PRO-LC003",
                                        severity=Severity.CRITICAL,
                                        domain=ContractDomain.URDF_CONTRACT,
                                        file_path=str(yf),
                                        line=_find_yaml_line(raw_lines, leaf, jraw, start_after_key=ctrl_key or None),
                                        message=(
                                            f"Controller config `{key_path}` references joint `{jraw}` missing from URDF `<joint>` definitions.{hint}"
                                        ),
                                        suggestion="Fix joint name to match URDF `<joint name=...>` so controller_manager can claim interfaces.",
                                        compliance_clauses=_CONTRACT_COMPLIANCE_CLAUSES,
                                    )
                                )

    # 3) Root-slash remappings inside namespaced launches AND root-slash C++/Py topics (PRO-LC006)
    for nd in all_nodes:
        if nd.file_path in namespaced_launch_files or bool(nd.namespace):
            for src_t, dst_t in nd.remappings:
                if dst_t.startswith("/") and dst_t not in _GLOBAL_ALLOWED_TOPICS:
                    findings.append(
                        ContractFinding(
                            rule_id="PRO-LC006",
                            severity=Severity.HIGH,
                            domain=ContractDomain.NAMESPACE,
                            file_path=nd.file_path,
                            line=nd.line,
                            message=(
                                f"Launch remapping `({src_t!r}, {dst_t!r})` uses a leading `/` inside namespaced launch "
                                f"`{Path(nd.file_path).name}`. Root-slash targets bypass `PushRosNamespace` isolation."
                            ),
                            suggestion=f"Drop leading `/` from remapping target (`{dst_t.lstrip('/')!r}`).",
                            compliance_clauses=_CONTRACT_COMPLIANCE_CLAUSES,
                        )
                    )

    seen_lc006: Set[Tuple[str, str, str, int]] = set()
    for ep in endpoints:
        if (
            ep.package_name in namespaced_launch_pkgs
            and ep.topic.startswith("/")
            and ep.topic not in _GLOBAL_ALLOWED_TOPICS
            and ep.topic not in global_remaps
        ):
            lc006_key = (ep.package_name, ep.topic, ep.file_path, ep.line)
            if lc006_key in seen_lc006:
                continue
            seen_lc006.add(lc006_key)
            findings.append(
                ContractFinding(
                    rule_id="PRO-LC006",
                    severity=Severity.MEDIUM,
                    domain=ContractDomain.NAMESPACE,
                    file_path=ep.file_path,
                    line=ep.line,
                    message=(
                        f"Topic `{ep.topic}` uses a leading `/` inside package `{ep.package_name}`, whose launch files "
                        "apply `PushRosNamespace` / `namespace`. Hardcoded root topics bypass ROS 2 namespacing."
                    ),
                    suggestion=f"Drop leading `/` (`\"{ep.topic.lstrip('/')}\"`) or remap `{ep.topic}` in the launch file.",
                    compliance_clauses=_CONTRACT_COMPLIANCE_CLAUSES,
                )
            )

    return findings, len(all_nodes), global_remaps

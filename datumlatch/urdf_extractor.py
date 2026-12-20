"""URDF, static Xacro macro expander, and `<ros2_control>` interface topology extractor."""

from __future__ import annotations

import ast
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from datumlatch.models import URDFTopology

STANDARD_ROS_FRAMES = frozenset(
    {
        "map",
        "odom",
        "world",
        "earth",
        "base_link",
        "base_footprint",
    }
)

_XACRO_NS = "http://wiki.ros.org/xacro"
_XACRO_VAR_RE = re.compile(r"\$\{[^}]+\}|\$\([^)]+\)")
_FIND_PKG_RE = re.compile(r"\$\(find(?:-pkg-share)?\s+([^)\s]+)\)")
_ARG_REF_RE = re.compile(r"\$\(arg\s+([^)\s]+)\)")
_DOLLAR_BRACE_RE = re.compile(r"\$\{([^}]+)\}")
_OPEN_TAG_RE = re.compile(r"<([A-Za-z_][\w:-]*)(\s[^>]*)?>")
_LINK_RE = re.compile(r"<link\b[^>]*\bname\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
_JOINT_RE = re.compile(r"<joint\b[^>]*\bname\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
_PARENT_RE = re.compile(r"<parent\b[^>]*\blink\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
_CHILD_RE = re.compile(r"<child\b[^>]*\blink\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)


def _infer_package_name(path: Path) -> str:
    cur = path.parent
    for _ in range(6):
        if (cur / "package.xml").exists():
            return cur.name
        if cur.parent == cur:
            break
        cur = cur.parent
    return ""


def _clean_xacro_name(raw: str) -> str:
    """Strip unresolved xacro placeholders like `${prefix}base_link`."""
    cleaned = _XACRO_VAR_RE.sub("", raw.strip())
    return cleaned.lstrip("_/").strip()


def _tag_local_and_ns(elem: ET.Element) -> Tuple[str, bool]:
    tag = elem.tag
    if tag.startswith("{"):
        uri, local = tag[1:].split("}", 1)
        return local.lower(), ("xacro" in uri.lower())
    if ":" in tag:
        pref, local = tag.split(":", 1)
        return local.lower(), (pref.lower() == "xacro")
    return tag.lower(), False


def _safe_xml_fromstring(text: str) -> Optional[ET.Element]:
    """Parse XML rejecting DOCTYPE/ENTITY declarations to block XXE/entity expansion."""
    if re.search(r"<!(?:DOCTYPE|ENTITY)\b", text, re.IGNORECASE):
        return None
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        return None


def _parse_xml_with_xacro_ns(text: str) -> Optional[ET.Element]:
    """Parse XML/Xacro defensively, stripping comments and injecting `xmlns:xacro` safely."""
    candidate = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
    if "xacro:" in candidate and "xmlns:xacro" not in candidate:
        def _inject_ns(m: re.Match[str]) -> str:
            tag = m.group(1)
            if tag.startswith("?"):
                return m.group(0)
            raw_attrs = (m.group(2) or "").rstrip()
            if raw_attrs.endswith("/"):
                attrs = raw_attrs[:-1].rstrip()
                if attrs:
                    attrs = " " + attrs
                return f"<{tag}{attrs} xmlns:xacro=\"{_XACRO_NS}\"/>"
            attrs = (" " + raw_attrs) if raw_attrs else ""
            return f"<{tag}{attrs} xmlns:xacro=\"{_XACRO_NS}\">"

        candidate = _OPEN_TAG_RE.sub(_inject_ns, candidate, count=1)
    return _safe_xml_fromstring(candidate)


def _coerce_bool(val: object) -> Optional[bool]:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off", ""):
            return False
    return None


def _safe_eval_ast(node: ast.AST, scope: Dict[str, str]) -> Optional[object]:
    """Safely evaluate basic Xacro `${...}` expressions without `eval()`."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in scope:
            return scope[node.id]
        if node.id == "True":
            return True
        if node.id == "False":
            return False
        return None
    if isinstance(node, ast.UnaryOp):
        v = _safe_eval_ast(node.operand, scope)
        if v is None:
            return None
        if isinstance(node.op, ast.Not):
            b = _coerce_bool(v)
            return (not b) if b is not None else (not bool(v))
        if isinstance(node.op, ast.USub) and isinstance(v, (int, float)):
            return -v
        return None
    if isinstance(node, ast.BoolOp):
        vals = [_safe_eval_ast(v, scope) for v in node.values]
        bools = [_coerce_bool(v) if v is not None else None for v in vals]
        if any(b is None for b in bools):
            return None
        if isinstance(node.op, ast.And):
            return all(bool(b) for b in bools)
        if isinstance(node.op, ast.Or):
            return any(bool(b) for b in bools)
        return None
    if isinstance(node, ast.BinOp):
        l = _safe_eval_ast(node.left, scope)
        r = _safe_eval_ast(node.right, scope)
        if l is None or r is None:
            return None
        if isinstance(node.op, ast.Add):
            if isinstance(l, str) or isinstance(r, str):
                return f"{l}{r}"
            if isinstance(l, (int, float)) and isinstance(r, (int, float)):
                return l + r
        elif isinstance(node.op, ast.Sub) and isinstance(l, (int, float)) and isinstance(r, (int, float)):
            return l - r
        elif isinstance(node.op, ast.Mult) and isinstance(l, (int, float)) and isinstance(r, (int, float)):
            return l * r
        return None
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        l = _safe_eval_ast(node.left, scope)
        r = _safe_eval_ast(node.comparators[0], scope)
        if l is None or r is None:
            return None
        op = node.ops[0]
        if isinstance(op, ast.Eq):
            return str(l) == str(r)
        if isinstance(op, ast.NotEq):
            return str(l) != str(r)
        return None
    if isinstance(node, ast.Subscript):
        val = _safe_eval_ast(node.value, scope)
        idx = _safe_eval_ast(node.slice, scope)
        if isinstance(val, (dict, list, str)) and idx is not None:
            try:
                return val[idx]  # type: ignore[index]
            except (KeyError, IndexError, TypeError):
                return None
        return None
    if isinstance(node, ast.IfExp):
        cond = _safe_eval_ast(node.test, scope)
        if cond is None:
            return None
        b = _coerce_bool(cond)
        return _safe_eval_ast(node.body if (b if b is not None else bool(cond)) else node.orelse, scope)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        recv = _safe_eval_ast(node.func.value, scope)
        if isinstance(recv, str) and node.func.attr == "replace" and len(node.args) == 2:
            a = _safe_eval_ast(node.args[0], scope)
            b = _safe_eval_ast(node.args[1], scope)
            if isinstance(a, str) and isinstance(b, str):
                return recv.replace(a, b)
    return None


def _unquote_empty_xacro(val: str) -> str:
    """In Xacro XML attributes, literal `''` represents an empty string."""
    s = val.strip()
    if s in ("''", '""'):
        return ""
    return s


def _resolve_xacro_expr(raw: str, scope: Dict[str, str], pkg_dirs: Dict[str, Path]) -> str:
    """Substitute `$(arg ...)`, `$(find ...)`, and simple `${...}` Xacro expressions."""
    if not raw:
        return ""
    out = _unquote_empty_xacro(raw)

    def repl_find(m: re.Match[str]) -> str:
        pkg = m.group(1)
        return pkg_dirs[pkg].as_posix() if pkg in pkg_dirs else m.group(0)

    for _ in range(3):
        out = _FIND_PKG_RE.sub(repl_find, out)
        out = _ARG_REF_RE.sub(lambda m: scope.get(f"arg:{m.group(1)}", scope.get(m.group(1), m.group(0))), out)

        def repl_brace(m: re.Match[str]) -> str:
            expr = m.group(1).strip()
            if expr in scope:
                return scope[expr]
            try:
                tree = ast.parse(expr, mode="eval")
                val = _safe_eval_ast(tree.body, scope)
                if val is not None:
                    return str(val)
            except SyntaxError:
                pass
            return m.group(0)

        new_out = _DOLLAR_BRACE_RE.sub(repl_brace, out)
        if new_out == out:
            break
        out = new_out
    return _unquote_empty_xacro(out)


def _eval_xacro_cond(expr_raw: str, scope: Dict[str, str], pkg_dirs: Dict[str, Path]) -> Optional[bool]:
    """Evaluate a `xacro:if` / `xacro:unless` condition expression statically when possible."""
    resolved = _resolve_xacro_expr(expr_raw, scope, pkg_dirs).strip()
    if "${" in resolved or "$(" in resolved:
        return None
    direct = _coerce_bool(resolved)
    if direct is not None:
        return direct
    try:
        tree = ast.parse(resolved, mode="eval")
        val = _safe_eval_ast(tree.body, scope)
        if val is not None:
            return _coerce_bool(val)
    except SyntaxError:
        pass
    return None


def _parse_macro_params(params_spec: str) -> List[Tuple[str, str, bool]]:
    """Parse Xacro `params="prefix:='left_' *origin"` into `(name, default, is_block)` tuples."""
    parsed: List[Tuple[str, str, bool]] = []
    tokens = re.findall(r"(?:[^\s\"']+|\"[^\"]*\"|'[^']*')+", params_spec or "")
    for tok in tokens:
        is_block = False
        if tok.startswith("*"):
            is_block = True
            tok = tok[1:]
        if ":=" in tok:
            name, default = tok.split(":=", 1)
            default = default.strip().strip("'\"")
        elif "=" in tok:
            name, default = tok.split("=", 1)
            default = default.strip().strip("'\"")
        else:
            name, default = tok, ""
        name = name.lstrip("*").strip()
        if name:
            parsed.append((name, default, is_block))
    return parsed


def _build_package_index(paths: Iterable[Path]) -> Dict[str, Path]:
    """Map ROS package names to root directories from ancestor `package.xml` files."""
    pkg_dirs: Dict[str, Path] = {}
    seen_dirs: Set[Path] = set()
    for p in paths:
        cur = p.parent
        for _ in range(6):
            if cur in seen_dirs:
                break
            seen_dirs.add(cur)
            if (cur / "package.xml").exists():
                pkg_dirs.setdefault(cur.name, cur)
                break
            if cur.parent == cur:
                break
            cur = cur.parent
    return pkg_dirs


class _XacroWorkspaceExpander:
    """Static bounded Xacro macro/include expander with external package detection."""

    def __init__(self, paths: List[Path]) -> None:
        self.paths = paths
        self.pkg_dirs = _build_package_index(paths)
        self.macros: Dict[str, ET.Element] = {}
        self.file_macros: Dict[Path, Dict[str, ET.Element]] = {}
        self.parsed_roots: Dict[Path, Optional[ET.Element]] = {}
        self.has_external_includes = False
        self.external_include_pkgs: Set[str] = set()

        for p in paths:
            pkg_owner = _infer_package_name(p) or "<root>"
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                self.parsed_roots[p] = None
                continue
            uncommented = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
            for inc_m in re.finditer(
                r"<(?:xacro:)?include\b[^>]*\bfilename\s*=\s*[\"']([^\"']+)[\"']",
                uncommented,
                re.IGNORECASE,
            ):
                for m in _FIND_PKG_RE.finditer(inc_m.group(1)):
                    if m.group(1) not in self.pkg_dirs:
                        self.has_external_includes = True
                        self.external_include_pkgs.add(pkg_owner)
            root = _parse_xml_with_xacro_ns(text)
            self.parsed_roots[p] = root
            if root is not None:
                f_macros: Dict[str, ET.Element] = {}
                self._index_macros(root, f_macros)
                self.file_macros[p] = f_macros

    def _index_macros(self, elem: ET.Element, target: Dict[str, ET.Element]) -> None:
        local, is_xacro = _tag_local_and_ns(elem)
        if is_xacro and local == "macro":
            mname = elem.attrib.get("name", "").strip()
            if mname:
                self.macros[mname] = elem
                target[mname] = elem
            return
        for child in elem:
            self._index_macros(child, target)

    def _resolve_include_path(self, filename_expr: str, current_file: Path, scope: Dict[str, str]) -> Optional[Path]:
        resolved = _resolve_xacro_expr(filename_expr, scope, self.pkg_dirs)
        if "$(find" in resolved or "$" in resolved:
            if "$(find" in resolved:
                self.has_external_includes = True
                self.external_include_pkgs.add(_infer_package_name(current_file) or "<root>")
            return None
        cand = Path(resolved)
        if not cand.is_absolute():
            cand = (current_file.parent / cand).resolve()
        else:
            cand = cand.resolve()
        if cand.exists() and cand.is_file():
            return cand
        return None

    def collect_from_workspace(self) -> Tuple[
        Set[str],
        Set[str],
        List[Tuple[str, str, str]],
        Dict[str, Set[str]],
        Dict[str, Set[str]],
        Set[str],
        Dict[str, Set[str]],
        Dict[str, Set[str]],
        Dict[str, Set[str]],
        Set[str],
    ]:
        links: Set[str] = set()
        joints: Set[str] = set()
        edges: List[Tuple[str, str, str]] = []
        links_by_pkg: Dict[str, Set[str]] = {}
        joints_by_pkg: Dict[str, Set[str]] = {}
        rc_joints: Set[str] = set()
        rc_cmd: Dict[str, Set[str]] = {}
        rc_state: Dict[str, Set[str]] = {}
        rc_gpio: Dict[str, Set[str]] = {}
        rc_sensors: Set[str] = set()

        def record_link(lname: str, pkg: str) -> None:
            links.add(lname)
            if pkg:
                links_by_pkg.setdefault(pkg, set()).add(lname)

        def record_joint(jname: str, pkg: str) -> None:
            joints.add(jname)
            if pkg:
                joints_by_pkg.setdefault(pkg, set()).add(jname)

        def walk_element(
            elem: ET.Element,
            current_file: Path,
            pkg_owner: str,
            scope: Dict[str, str],
            blocks: Dict[str, ET.Element],
            ns_macros: Dict[str, Dict[str, ET.Element]],
            depth: int,
            budget: List[int],
            in_ros2_control: bool,
        ) -> None:
            if depth > 8 or budget[0] <= 0:
                return

            local, is_xacro = _tag_local_and_ns(elem)
            if is_xacro:
                if local == "macro":
                    return
                if local == "arg":
                    aname = elem.attrib.get("name", "").strip()
                    adef = _resolve_xacro_expr(elem.attrib.get("default", ""), scope, self.pkg_dirs)
                    if aname and f"arg:{aname}" not in scope:
                        scope[f"arg:{aname}"] = adef
                    return
                if local == "property":
                    pname = elem.attrib.get("name", "").strip()
                    raw_val = elem.attrib.get("value", elem.attrib.get("default", ""))
                    if pname:
                        scope[pname] = _resolve_xacro_expr(raw_val, scope, self.pkg_dirs)
                    return
                if local == "if":
                    cond = _eval_xacro_cond(elem.attrib.get("value", ""), scope, self.pkg_dirs)
                    if cond is False:
                        return
                    for ch in elem:
                        walk_element(ch, current_file, pkg_owner, scope, blocks, ns_macros, depth + 1, budget, in_ros2_control)
                    return
                if local == "unless":
                    cond = _eval_xacro_cond(elem.attrib.get("value", ""), scope, self.pkg_dirs)
                    if cond is True:
                        return
                    # When condition cannot be resolved statically, do NOT blindly merge `unless` with `if` hardware branches
                    if cond is None and in_ros2_control:
                        return
                    for ch in elem:
                        walk_element(ch, current_file, pkg_owner, scope, blocks, ns_macros, depth + 1, budget, in_ros2_control)
                    return
                if local == "include":
                    inc_raw = elem.attrib.get("filename", "")
                    inc_ns = elem.attrib.get("ns", "").strip()
                    inc_path = self._resolve_include_path(inc_raw, current_file, scope)
                    if inc_path is not None and inc_path in self.parsed_roots:
                        if inc_ns and inc_path in self.file_macros:
                            ns_macros.setdefault(inc_ns, {}).update(self.file_macros[inc_path])
                        inc_root = self.parsed_roots[inc_path]
                        if inc_root is not None:
                            # Isolate include scope copy when namespaced so sibling includes do not overwrite local properties
                            inc_scope = dict(scope) if inc_ns else scope
                            for ch in inc_root:
                                walk_element(ch, inc_path, pkg_owner, inc_scope, blocks, ns_macros, depth + 1, budget, in_ros2_control)
                    return
                if local == "insert_block":
                    bname = elem.attrib.get("name", "").strip()
                    if bname in blocks:
                        walk_element(blocks[bname], current_file, pkg_owner, scope, blocks, ns_macros, depth + 1, budget, in_ros2_control)
                    return

                macro_el: Optional[ET.Element] = None
                if "." in local:
                    mpref, mbase = local.split(".", 1)
                    macro_el = ns_macros.get(mpref, {}).get(mbase)
                    if macro_el is None:
                        macro_el = self.macros.get(mbase)
                else:
                    macro_el = self.macros.get(local)

                if macro_el is not None:
                    budget[0] -= 1
                    child_scope = dict(scope)
                    child_ns = {k: dict(v) for k, v in ns_macros.items()}
                    param_defs = _parse_macro_params(macro_el.attrib.get("params", ""))
                    call_children = list(elem)
                    child_blocks = dict(blocks)
                    block_idx = 0
                    for pname, pdefault, is_block in param_defs:
                        if is_block:
                            if block_idx < len(call_children):
                                child_blocks[pname] = call_children[block_idx]
                                block_idx += 1
                        elif pname in elem.attrib:
                            child_scope[pname] = _resolve_xacro_expr(elem.attrib[pname], scope, self.pkg_dirs)
                        elif pname not in child_scope:
                            child_scope[pname] = _resolve_xacro_expr(pdefault, child_scope, self.pkg_dirs)
                    for m_child in macro_el:
                        walk_element(m_child, current_file, pkg_owner, child_scope, child_blocks, child_ns, depth + 1, budget, in_ros2_control)
                    return

                for ch in elem:
                    walk_element(ch, current_file, pkg_owner, scope, blocks, ns_macros, depth + 1, budget, in_ros2_control)
                return

            if local == "ros2_control":
                for ch in elem:
                    walk_element(ch, current_file, pkg_owner, scope, blocks, ns_macros, depth, budget, True)
                return

            if in_ros2_control:
                if local == "joint":
                    raw_j = _resolve_xacro_expr(elem.attrib.get("name", ""), scope, self.pkg_dirs)
                    jname = _clean_xacro_name(raw_j) if "$" in raw_j else raw_j.strip()
                    if jname:
                        rc_joints.add(jname)
                        for sub in elem:
                            slocal, _ = _tag_local_and_ns(sub)
                            iname = _resolve_xacro_expr(sub.attrib.get("name", ""), scope, self.pkg_dirs).strip()
                            if not iname:
                                continue
                            if slocal == "command_interface":
                                rc_cmd.setdefault(jname, set()).add(iname)
                            elif slocal == "state_interface":
                                rc_state.setdefault(jname, set()).add(iname)
                    return
                if local == "gpio":
                    raw_g = _resolve_xacro_expr(elem.attrib.get("name", ""), scope, self.pkg_dirs)
                    gname = _clean_xacro_name(raw_g) if "$" in raw_g else raw_g.strip()
                    if gname:
                        for sub in elem:
                            slocal, _ = _tag_local_and_ns(sub)
                            iname = _resolve_xacro_expr(sub.attrib.get("name", ""), scope, self.pkg_dirs).strip()
                            if iname and slocal in ("command_interface", "state_interface"):
                                rc_gpio.setdefault(gname, set()).add(iname)
                    return
                if local == "sensor":
                    raw_s = _resolve_xacro_expr(elem.attrib.get("name", ""), scope, self.pkg_dirs)
                    sname = _clean_xacro_name(raw_s)
                    if sname:
                        rc_sensors.add(sname)
                    return
                for ch in elem:
                    walk_element(ch, current_file, pkg_owner, scope, blocks, ns_macros, depth, budget, True)
                return

            if local == "link":
                raw_l = _resolve_xacro_expr(elem.attrib.get("name", ""), scope, self.pkg_dirs)
                lname = _clean_xacro_name(raw_l) if "$" in raw_l else raw_l.strip()
                if lname:
                    record_link(lname, pkg_owner)
            elif local == "joint":
                raw_j = _resolve_xacro_expr(elem.attrib.get("name", ""), scope, self.pkg_dirs)
                jname = _clean_xacro_name(raw_j) if "$" in raw_j else raw_j.strip()
                if jname:
                    record_joint(jname, pkg_owner)
                parent = ""
                child = ""
                for sub in elem:
                    slocal, _ = _tag_local_and_ns(sub)
                    if slocal == "parent":
                        rp = _resolve_xacro_expr(sub.attrib.get("link", ""), scope, self.pkg_dirs)
                        parent = _clean_xacro_name(rp) if "$" in rp else rp.strip()
                    elif slocal == "child":
                        rc = _resolve_xacro_expr(sub.attrib.get("link", ""), scope, self.pkg_dirs)
                        child = _clean_xacro_name(rc) if "$" in rc else rc.strip()
                if parent and child:
                    record_link(parent, pkg_owner)
                    record_link(child, pkg_owner)
                    edges.append((jname or "joint", parent, child))

            for ch in elem:
                walk_element(ch, current_file, pkg_owner, scope, blocks, ns_macros, depth, budget, False)

        for p in self.paths:
            root = self.parsed_roots.get(p)
            if root is None:
                continue
            pkg_owner = _infer_package_name(p)
            walk_element(root, p, pkg_owner, {}, {}, {}, 0, [500], False)

        # Regex fallback strictly for XML-unparseable URDF/Xacro files
        for p in self.paths:
            if self.parsed_roots.get(p) is not None:
                continue
            pkg_owner = _infer_package_name(p)
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for m in _LINK_RE.finditer(text):
                n = _clean_xacro_name(m.group(1))
                if n:
                    record_link(n, pkg_owner)
            for m in _JOINT_RE.finditer(text):
                jn = _clean_xacro_name(m.group(1))
                if jn:
                    record_joint(jn, pkg_owner)
            for m in _PARENT_RE.finditer(text):
                n = _clean_xacro_name(m.group(1))
                if n:
                    record_link(n, pkg_owner)
            for m in _CHILD_RE.finditer(text):
                n = _clean_xacro_name(m.group(1))
                if n:
                    record_link(n, pkg_owner)

        return links, joints, edges, links_by_pkg, joints_by_pkg, rc_joints, rc_cmd, rc_state, rc_gpio, rc_sensors


def extract_urdf_topology(paths: Iterable[Path]) -> URDFTopology:
    """Parse `.urdf` and `.xacro` files (with conditional static Xacro macro expansion & `<ros2_control>` extraction)."""
    path_list = list(paths)
    if not path_list:
        return URDFTopology()

    expander = _XacroWorkspaceExpander(path_list)
    (
        links,
        joints,
        edges,
        links_by_pkg,
        joints_by_pkg,
        rc_joints,
        rc_cmd,
        rc_state,
        rc_gpio,
        rc_sensors,
    ) = expander.collect_from_workspace()
    return URDFTopology(
        links=links,
        joints=joints,
        joint_edges=edges,
        source_files=[str(p) for p in path_list],
        links_by_package=links_by_pkg,
        joints_by_package=joints_by_pkg,
        ros2_control_joints=rc_joints,
        ros2_control_command_interfaces=rc_cmd,
        ros2_control_state_interfaces=rc_state,
        ros2_control_gpio_interfaces=rc_gpio,
        ros2_control_sensors=rc_sensors,
        has_external_xacro_includes=expander.has_external_includes,
        external_xacro_packages=expander.external_include_pkgs,
    )

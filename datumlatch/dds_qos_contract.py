"""Static cross-node DDS QoS compatibility verifier for ROS 2 (tree-sitter-cpp AST, Python AST, XML, Controller YAML)."""

from __future__ import annotations

import ast
import re
import xml.etree.ElementTree as ET
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import tree_sitter_cpp
import yaml
from tree_sitter import Language, Node, Parser

from datumlatch.models import (
    ContractDomain,
    ContractFinding,
    Durability,
    EndpointContract,
    QoSProfileSpec,
    Reliability,
    Severity,
)

_CPP_LANGUAGE = Language(tree_sitter_cpp.language())
_INT_LITERAL_RE = re.compile(r"^\d+$")

_TRACE_QOS_CLAUSES = (
    "EU Machinery Regulation (EU) 2023/1230 Annex IV Part A: Software verification & change-control records",
    "ISO 10218-1/2:2025 / ISO 3691-4:2023: Inter-node communication & state delivery checks",
    "EU CRA (Regulation (EU) 2024/2847) Annex I Parts I & II: Secure-by-default configuration integrity",
)

_WRAPPERS_PUB = {
    "create_publisher",
    "RealtimePublisher",
    "ManagedNitrosPublisher",
}
_WRAPPERS_SUB = {
    "create_subscription",
    "TwistSubscriber",
    "InterProcessPollingSubscriber",
}


def _has_cpp_literal_prefix(line: str, pos: int) -> bool:
    """Return True if `pos` begins an unprefixed or L/u/U/u8-prefixed C++ literal."""
    if pos == 0:
        return True
    prev = line[pos - 1]
    if not (prev.isalnum() or prev == "_"):
        return True
    if prev in ("L", "u", "U"):
        return pos == 1 or not (line[pos - 2].isalnum() or line[pos - 2] == "_")
    if pos >= 2 and line[pos - 2 : pos] == "u8":
        return pos == 2 or not (line[pos - 3].isalnum() or line[pos - 3] == "_")
    return False


def strip_cpp_comments(lines: List[str]) -> List[str]:
    """Strip C++ `//` and `/* ... */` comments while preserving exact 1-based line numbers."""
    out: List[str] = []
    in_block = False
    raw_end: Optional[str] = None
    for line in lines:
        res: List[str] = []
        i = 0
        n = len(line)
        in_str = False
        in_char = False
        while i < n:
            ch = line[i]
            nxt = line[i + 1] if i + 1 < n else ""
            if in_block:
                if ch == "*" and nxt == "/":
                    in_block = False
                    i += 2
                    continue
                i += 1
                continue
            if raw_end is not None:
                if line.startswith(raw_end, i):
                    res.append(raw_end)
                    i += len(raw_end)
                    raw_end = None
                    continue
                res.append(ch)
                i += 1
                continue
            if in_str or in_char:
                res.append(ch)
                if ch == "\\" and i + 1 < n:
                    res.append(nxt)
                    i += 2
                    continue
                if in_str and ch == '"':
                    in_str = False
                elif in_char and ch == "'":
                    in_char = False
                i += 1
                continue
            # C++11 raw string literal: R"delim(...)delim" (or L/u/U/u8 prefix)
            if ch == "R" and nxt == '"' and _has_cpp_literal_prefix(line, i):
                lparen = line.find("(", i + 2)
                if lparen != -1:
                    delim = line[i + 2 : lparen]
                    if len(delim) <= 16 and not any(c.isspace() or c in '()\\"' for c in delim):
                        raw_end = ")" + delim + '"'
                        res.append(line[i : lparen + 1])
                        i = lparen + 1
                        continue
            if ch == '"':
                in_str = True
                res.append(ch)
                i += 1
                continue
            # Ignore C++14 digit separators such as 1'000 or 0xFF'AA while handling L/u/U/u8'...'
            if ch == "'" and _has_cpp_literal_prefix(line, i):
                in_char = True
                res.append(ch)
                i += 1
                continue
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_block = True
                i += 2
                continue
            res.append(ch)
            i += 1
        out.append("".join(res))
    return out


def _node_text(node: Optional[Node], src_bytes: bytes) -> str:
    if node is None:
        return ""
    return src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _walk_ts(root: Node) -> Iterable[Node]:
    stack: List[Node] = [root]
    while stack:
        cur = stack.pop()
        yield cur
        for ch in reversed(cur.children):
            stack.append(ch)


def _find_child(node: Node, kind: str) -> Optional[Node]:
    for ch in node.children:
        if ch.type == kind:
            return ch
    return None


def _split_arg_nodes(arg_list_node: Optional[Node]) -> List[Node]:
    if arg_list_node is None:
        return []
    return [ch for ch in arg_list_node.children if ch.type not in ("(", ")", ",")]


def _extract_string_literal_from_ts(node: Optional[Node], src_bytes: bytes) -> Optional[str]:
    """Extract concatenated C++ string literals strictly (rejecting runtime variable concatenations)."""
    if node is None:
        return None
    if node.type == "string_literal":
        txt = _node_text(node, src_bytes)
        if txt.startswith('"') and txt.endswith('"') and len(txt) >= 2:
            return txt[1:-1]
        return None
    if node.type == "concatenated_string":
        parts: List[str] = []
        for ch in node.children:
            if ch.type == "string_literal":
                s = _extract_string_literal_from_ts(ch, src_bytes)
                if s is None:
                    return None
                parts.append(s)
            elif ch.is_named:
                return None
        return "".join(parts) if parts else None
    return None


def _last_match_end(pattern: str, text: str) -> int:
    pos = -1
    for m in re.finditer(pattern, text):
        pos = m.end()
    return pos


def _parse_cpp_qos_text(
    clean: str,
    var_map: Dict[str, QoSProfileSpec],
    custom_presets: Optional[Dict[str, QoSProfileSpec]] = None,
) -> QoSProfileSpec:
    """Resolve a C++ QoS expression (excluding raw ternaries) into a normalized QoSProfileSpec."""
    clean = " ".join(clean.split())
    if clean in var_map:
        return replace(var_map[clean], source_expr=clean)

    reliability = Reliability.RELIABLE
    durability = Durability.VOLATILE
    depth: Optional[int] = 10
    is_clock = False

    m_base = re.match(r"^(\w+)\s*(?:\.|$)", clean)
    if m_base and m_base.group(1) in var_map:
        base = var_map[m_base.group(1)]
        reliability = base.reliability
        durability = base.durability
        depth = base.depth
        is_clock = base.is_clock_qos

    matched_custom = False
    if custom_presets:
        for pname, pspec in custom_presets.items():
            if re.search(rf"\b{re.escape(pname)}\b", clean):
                reliability = pspec.reliability
                durability = pspec.durability
                matched_custom = True
                break

    if not matched_custom:
        if "SensorDataQoS" in clean or "rmw_qos_profile_sensor_data" in clean:
            reliability = Reliability.BEST_EFFORT
            durability = Durability.VOLATILE
            depth = 5
        elif "ClockQoS" in clean:
            reliability = Reliability.BEST_EFFORT
            durability = Durability.VOLATILE
            depth = 1
            is_clock = True
        elif re.search(r"\bLatched\w*QoS\b", clean):
            reliability = Reliability.RELIABLE
            durability = Durability.TRANSIENT_LOCAL
            depth = 1
        elif _INT_LITERAL_RE.match(clean):
            depth = int(clean)
            reliability = Reliability.RELIABLE
            durability = Durability.VOLATILE

    m_depth = re.search(r"(?:QoS\s*[({]\s*(?:rclcpp::KeepLast\s*[({]\s*)?|KeepLast\s*[({]\s*)(\d+)", clean)
    if m_depth:
        depth = int(m_depth.group(1))

    pos_be = _last_match_end(
        r"(?:\.|->)\s*best_effort\s*\(|\bbest_effort\s*\(\s*\)|ReliabilityPolicy::BestEffort|RMW_QOS_POLICY_RELIABILITY_BEST_EFFORT",
        clean,
    )
    pos_rel = _last_match_end(
        r"(?:\.|->)\s*reliable\s*\(|\breliable\s*\(\s*\)|ReliabilityPolicy::Reliable|RMW_QOS_POLICY_RELIABILITY_RELIABLE",
        clean,
    )
    if pos_be > pos_rel and pos_be != -1:
        reliability = Reliability.BEST_EFFORT
    elif pos_rel > pos_be and pos_rel != -1:
        reliability = Reliability.RELIABLE

    pos_tl = _last_match_end(
        r"(?:\.|->)\s*transient_local\s*\(|\btransient_local\s*\(\s*\)|DurabilityPolicy::TransientLocal|RMW_QOS_POLICY_DURABILITY_TRANSIENT_LOCAL",
        clean,
    )
    pos_vol = _last_match_end(
        r"(?:\.|->)\s*durability_volatile\s*\(|\bdurability_volatile\s*\(\s*\)|DurabilityPolicy::Volatile|RMW_QOS_POLICY_DURABILITY_VOLATILE",
        clean,
    )
    if pos_tl > pos_vol and pos_tl != -1:
        durability = Durability.TRANSIENT_LOCAL
    elif pos_vol > pos_tl and pos_vol != -1:
        durability = Durability.VOLATILE

    return QoSProfileSpec(
        reliability=reliability,
        durability=durability,
        depth=depth,
        is_clock_qos=is_clock,
        source_expr=clean,
    )


def _parse_cpp_qos_ast(
    node: Optional[Node],
    src_bytes: bytes,
    var_map: Dict[str, QoSProfileSpec],
    custom_presets: Optional[Dict[str, QoSProfileSpec]] = None,
) -> QoSProfileSpec:
    """Resolve a C++ QoS AST node (including ternary conditional_expression) cleanly."""
    if node is None:
        return QoSProfileSpec()
    if node.type == "parenthesized_expression":
        named = [c for c in node.children if c.is_named]
        if len(named) == 1:
            return _parse_cpp_qos_ast(named[0], src_bytes, var_map, custom_presets)
    if node.type == "conditional_expression":
        named = [c for c in node.children if c.is_named]
        if len(named) >= 3:
            b1 = _parse_cpp_qos_ast(named[1], src_bytes, var_map, custom_presets)
            b2 = _parse_cpp_qos_ast(named[2], src_bytes, var_map, custom_presets)
            rel = b1.reliability if b1.reliability == b2.reliability else Reliability.UNKNOWN
            dur = b1.durability if b1.durability == b2.durability else Durability.UNKNOWN
            return QoSProfileSpec(
                reliability=rel,
                durability=dur,
                depth=b1.depth if b1.depth == b2.depth else None,
                source_expr=" ".join(_node_text(node, src_bytes).split()),
            )
    return _parse_cpp_qos_text(_node_text(node, src_bytes), var_map, custom_presets)


def _extract_custom_cpp_qos_presets(cpp_files: Iterable[Path]) -> Dict[str, QoSProfileSpec]:
    """Discover repository-defined `class <Name> : public rclcpp::QoS` subclasses via tree-sitter-cpp."""
    presets: Dict[str, QoSProfileSpec] = {}
    parser = Parser(_CPP_LANGUAGE)
    for cf in cpp_files:
        try:
            src_bytes = cf.read_bytes()
        except OSError:
            continue
        if b"rclcpp::QoS" not in src_bytes:
            continue
        tree = parser.parse(src_bytes)
        for node in _walk_ts(tree.root_node):
            if node.type not in ("class_specifier", "struct_specifier"):
                continue
            base_clause = _find_child(node, "base_class_clause")
            if base_clause is None or "rclcpp::QoS" not in _node_text(base_clause, src_bytes):
                continue
            name_node = _find_child(node, "type_identifier")
            cname = _node_text(name_node, src_bytes).strip()
            if not cname:
                continue
            body_txt = _node_text(node, src_bytes)
            spec = _parse_cpp_qos_text(body_txt, {})
            presets[cname] = replace(spec, source_expr=cname)
    return presets


def _extract_function_name(fn_node: Node, src_bytes: bytes) -> str:
    decl = _find_child(fn_node, "function_declarator")
    if decl is None:
        return ""
    for ch in decl.children:
        if ch.type in ("qualified_identifier", "identifier", "field_identifier"):
            return _node_text(ch, src_bytes)
    return ""


def _class_from_fn_name(fn_name: str) -> str:
    if "::" in fn_name:
        parts = [p for p in fn_name.split("::")[:-1] if p]
        for p in reversed(parts):
            if p and p[0].isupper():
                return p
    return ""


def _class_from_enclosing(node: Node, src_bytes: bytes) -> str:
    cur: Optional[Node] = node
    while cur is not None:
        if cur.type in ("class_specifier", "struct_specifier"):
            tn = _find_child(cur, "type_identifier")
            if tn is not None:
                return _node_text(tn, src_bytes)
        elif cur.type == "function_definition":
            cname = _class_from_fn_name(_extract_function_name(cur, src_bytes))
            if cname:
                return cname
        cur = cur.parent
    return ""


def _detect_on_change_in_function(fn_node: Optional[Node], src_bytes: bytes, file_text: str) -> Set[str]:
    """Detect emit-on-change publisher variables inside a single C++ function AST scope."""
    on_change: Set[str] = set()

    # Dedicated generic helper calls anywhere in file
    for m in re.finditer(
        r"\b\w*(?:publish\w*(?:on_change|if_changed)|emit\w*(?:on_change|if_changed))\s*\(\s*\*?\s*(\w+)",
        file_text,
        re.IGNORECASE,
    ):
        on_change.add(m.group(1))

    if fn_node is None:
        return on_change

    fn_name = _extract_function_name(fn_node, src_bytes)
    is_lifecycle_hook = any(k in fn_name.lower() for k in ("on_activate", "on_configure"))

    # Inspect publish call sites strictly within this function body
    fn_bytes_start = fn_node.start_byte
    fn_text = _node_text(fn_node, src_bytes)
    for node in _walk_ts(fn_node):
        if node.type != "call_expression":
            continue
        callee = _node_text(node.child_by_field_name("function"), src_bytes)
        m_pub = re.search(r"(\w+)\s*(?:->|\.)\s*(?:try_publish|unlockAndPublish|publish)\s*$", callee)
        if not m_pub:
            continue
        pub_var = m_pub.group(1)

        if is_lifecycle_hook or callee.endswith("unlockAndPublish"):
            # Only treat RealtimePublisher unlockAndPublish as on-change when gated inside a diff `if`
            if is_lifecycle_hook:
                on_change.add(pub_var)
                continue

        # Check enclosing `if_statement` conditions directly wrapping this publish() call
        in_state_diff_if = False
        cur: Optional[Node] = node.parent
        while cur is not None and cur.id != fn_node.id:
            if cur.type == "if_statement":
                cond_node = cur.child_by_field_name("condition")
                cond_txt = _node_text(cond_node, src_bytes)
                if (
                    "nullptr" not in cond_txt
                    and not re.search(r"\b(?:time|stamp|tick|clock|dt|msec|nsec|sec)\b", cond_txt, re.IGNORECASE)
                    and (
                        "!=" in cond_txt
                        or re.search(
                            r"(?<![A-Za-z0-9_])(?:changed|dirty|prev|previous|last|old|cached)(?![A-Za-z0-9_])",
                            cond_txt,
                            re.IGNORECASE,
                        )
                    )
                ):
                    in_state_diff_if = True
                    break
            cur = cur.parent
        if in_state_diff_if:
            on_change.add(pub_var)
            continue

        # Or same-function early equality return BEFORE this publish, accompanied by state assignment or state-named check
        rel_offset = node.start_byte - fn_bytes_start
        preceding = fn_text[:rel_offset]
        m_early = re.search(
            r"\bif\s*\(([^)]*(?<![!=])==(?!=)[^)]*)\)\s*(?:\{[^}]*)?\breturn\b",
            preceding,
        )
        if m_early and "nullptr" not in m_early.group(1):
            # Require state-comparison signal (previous/last/old/cached/state assignment) so generic parameter guards don't FP
            cond_e = m_early.group(1)
            has_state_assign = bool(re.search(r"\b(?:last|prev|previous|old|cached)\w*\s*=|\w+\s*=\s*\w+\s*;", preceding))
            if has_state_assign and not re.search(r"\b(?:mode|enable|ok|valid)\b", cond_e, re.IGNORECASE) or re.search(
                r"\b(?:last|prev|previous|old|cached)\w*", cond_e, re.IGNORECASE
            ):
                on_change.add(pub_var)

    return on_change


def _apply_cpp_statement_to_vars(
    stmt_node: Node,
    src_bytes: bytes,
    vars_map: Dict[str, QoSProfileSpec],
    custom_presets: Optional[Dict[str, QoSProfileSpec]],
) -> None:
    """Update QoS variable map from a local declaration, class field_declaration, or expression statement."""
    if stmt_node.type in ("declaration", "field_declaration"):
        decl_text = " ".join(_node_text(stmt_node, src_bytes).split())
        # e.g., auto qos = ...; | rclcpp::QoS qos(10); | rmw_qos_profile_t q = ...; | member_qos_{10};
        if any(tok in decl_text for tok in ("QoS", "qos", "rmw_qos_profile")):
            init_decl = None
            for ch in _walk_ts(stmt_node):
                if ch.type == "init_declarator":
                    init_decl = ch
                    break
            has_assign = init_decl is not None and any(ch.type == "=" for ch in init_decl.children)
            if init_decl is not None and has_assign:
                id_node = _find_child(init_decl, "identifier") or _find_child(init_decl, "field_identifier")
                val_node = init_decl.child_by_field_name("value")
                if id_node is not None and val_node is not None:
                    vname = _node_text(id_node, src_bytes)
                    vars_map[vname] = _parse_cpp_qos_ast(val_node, src_bytes, vars_map, custom_presets)
                    return
            # C++11 in-class `=` default member initializer (`field_declaration` with `declarator` + `default_value`)
            def_val = stmt_node.child_by_field_name("default_value")
            decl_fid = stmt_node.child_by_field_name("declarator") or _find_child(stmt_node, "field_identifier")
            if def_val is not None and decl_fid is not None and decl_fid.type in ("field_identifier", "identifier"):
                vname = _node_text(decl_fid, src_bytes)
                vars_map[vname] = _parse_cpp_qos_ast(def_val, src_bytes, vars_map, custom_presets)
                return
            # Constructor / brace-init / default-preset form
            m_ctor = re.search(
                r"\b((?:rclcpp::)?(?:QoS|[A-Za-z_]\w*QoS)|rmw_qos_profile_t)\s+(\w+)\s*(?:[({]\s*(.*?)\s*[)}])?\s*;?$",
                decl_text,
            )
            if m_ctor:
                type_head = m_ctor.group(1)
                vname = m_ctor.group(2)
                rhs = (m_ctor.group(3) or "").strip()
                base_spec = _parse_cpp_qos_text(f"{type_head}()", vars_map, custom_presets)
                if not rhs:
                    vars_map[vname] = base_spec
                    return
                rhs_spec = _parse_cpp_qos_text(rhs, vars_map, custom_presets)
                is_specialized = type_head not in ("rclcpp::QoS", "QoS", "rmw_qos_profile_t")
                has_explicit_rel = bool(
                    re.search(r"best_effort\s*\(|reliable\s*\(|ReliabilityPolicy::|RMW_QOS_POLICY_RELIABILITY_", rhs)
                )
                has_explicit_dur = bool(
                    re.search(
                        r"transient_local\s*\(|durability_volatile\s*\(|DurabilityPolicy::|RMW_QOS_POLICY_DURABILITY_",
                        rhs,
                    )
                )
                if is_specialized:
                    depth = rhs_spec.depth if rhs_spec.depth is not None else base_spec.depth
                    rel = rhs_spec.reliability if has_explicit_rel else base_spec.reliability
                    dur = rhs_spec.durability if has_explicit_dur else base_spec.durability
                    vars_map[vname] = QoSProfileSpec(
                        reliability=rel,
                        durability=dur,
                        depth=depth,
                        is_clock_qos=base_spec.is_clock_qos,
                        source_expr=decl_text,
                    )
                elif _INT_LITERAL_RE.match(rhs) or rhs_spec.depth is not None:
                    vars_map[vname] = replace(rhs_spec, source_expr=decl_text)
                else:
                    vars_map[vname] = _parse_cpp_qos_text(f"{type_head}({rhs})", vars_map, custom_presets)
                return

    if stmt_node.type == "expression_statement":
        for sub in stmt_node.children:
            if sub.type == "assignment_expression":
                left_n = sub.child_by_field_name("left")
                right_n = sub.child_by_field_name("right")
                lhs_txt = _node_text(left_n, src_bytes).strip()
                m_lhs = re.search(r"(?:this->)?(\w+)$", lhs_txt)
                if m_lhs and right_n is not None:
                    vname = m_lhs.group(1)
                    rhs_txt = _node_text(right_n, src_bytes)
                    if (
                        vname in vars_map
                        or vname.endswith("_")
                        or vname.startswith("m_")
                        or any(tok in rhs_txt for tok in ("QoS", "qos", "rmw_qos_profile"))
                    ):
                        vars_map[vname] = _parse_cpp_qos_ast(right_n, src_bytes, vars_map, custom_presets)
                        return

    txt = " ".join(_node_text(stmt_node, src_bytes).split())
    for vname, cur in list(vars_map.items()):
        if re.search(rf"\b{re.escape(vname)}\b\s*\.", txt):
            updated = _parse_cpp_qos_text(txt, {vname: cur}, custom_presets)
            vars_map[vname] = replace(
                cur,
                reliability=updated.reliability,
                durability=updated.durability,
                depth=updated.depth if updated.depth is not None else cur.depth,
            )


def _extract_template_msg_type(fn_expr_node: Optional[Node], src_bytes: bytes) -> str:
    if fn_expr_node is None:
        return ""
    for sub in _walk_ts(fn_expr_node):
        if sub.type == "template_argument_list":
            raw = _node_text(sub, src_bytes).strip()
            if raw.startswith("<") and raw.endswith(">"):
                return raw[1:-1].strip()
    return ""


def _extract_controller_instance_map(yaml_files: Iterable[Path]) -> Dict[str, List[str]]:
    """Map C++ controller plugin class leaf names -> configured instance names from YAML."""
    mapping: Dict[str, List[str]] = {}
    for yf in yaml_files:
        try:
            docs = list(yaml.safe_load_all(yf.read_text(encoding="utf-8", errors="replace")))
        except (OSError, yaml.YAMLError):
            continue
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            _walk_cm_controllers(doc, mapping)
    return mapping


def _walk_cm_controllers(obj: object, mapping: Dict[str, List[str]]) -> None:
    if not isinstance(obj, dict):
        return
    for k, v in obj.items():
        if k == "controller_manager" and isinstance(v, dict):
            params = v.get("ros__parameters", {})
            if isinstance(params, dict):
                for cname, ccfg in params.items():
                    if isinstance(ccfg, dict) and isinstance(ccfg.get("type"), str):
                        leaf = ccfg["type"].split("/")[-1].strip()
                        if leaf:
                            mapping.setdefault(leaf, [])
                            if cname not in mapping[leaf]:
                                mapping[leaf].append(cname)
        elif isinstance(v, dict):
            _walk_cm_controllers(v, mapping)


def _infer_package_name(path: Path) -> str:
    cur = path.parent
    for _ in range(6):
        if (cur / "package.xml").exists():
            return cur.name
        if cur.parent == cur:
            break
        cur = cur.parent
    return ""


def _resolve_topic_variants(
    topic: str,
    class_name: str,
    controller_map: Dict[str, List[str]],
    remaps: Dict[str, str],
) -> List[str]:
    """Resolve `~/...` private topics using controller_manager YAML instance names or remaps."""
    norm = topic.strip()
    if norm in remaps:
        norm = remaps[norm]
    if norm.startswith("~/") and class_name in controller_map and controller_map[class_name]:
        return [f"{inst}/{norm[2:]}" for inst in controller_map[class_name]]
    return [norm.lstrip("/") if not norm.startswith("~/") else norm]


def extract_cpp_endpoints(
    path: Path,
    controller_map: Optional[Dict[str, List[str]]] = None,
    remaps: Optional[Dict[str, str]] = None,
    custom_presets: Optional[Dict[str, QoSProfileSpec]] = None,
) -> List[EndpointContract]:
    """Extract ROS 2 publishers/subscribers with function-scoped QoS via tree-sitter-cpp AST."""
    controller_map = controller_map or {}
    remaps = remaps or {}
    try:
        raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    clean_text = "\n".join(strip_cpp_comments(raw_lines))
    src_bytes = clean_text.encode("utf-8", errors="replace")
    parser = Parser(_CPP_LANGUAGE)
    tree = parser.parse(src_bytes)

    has_qos_override_opts = "qos_overriding_options" in clean_text
    pkg_name = _infer_package_name(path)
    endpoints: List[EndpointContract] = []
    seen_calls: Set[Tuple[int, int]] = set()

    # Gather file-level on-change calls (e.g. publishState helper separate from constructor init)
    file_on_change_vars: Set[str] = set()
    for fn_node in _walk_ts(tree.root_node):
        if fn_node.type == "function_definition":
            file_on_change_vars.update(_detect_on_change_in_function(fn_node, src_bytes, clean_text))

    # Gather declared C++ class fields + member QoS defaults (scoped strictly to fields, never function-local vars)
    declared_class_fields: Dict[str, Set[str]] = {}
    class_qos_vars: Dict[str, Dict[str, QoSProfileSpec]] = {}
    for cls_node in _walk_ts(tree.root_node):
        if cls_node.type not in ("class_specifier", "struct_specifier"):
            continue
        tn = _find_child(cls_node, "type_identifier")
        if tn is None:
            continue
        cname = _node_text(tn, src_bytes).strip()
        if not cname:
            continue
        f_list = _find_child(cls_node, "field_declaration_list")
        if f_list is None:
            continue
        fields_set = declared_class_fields.setdefault(cname, set())
        for fdecl in f_list.children:
            if fdecl.type != "field_declaration":
                continue
            for sub in _walk_ts(fdecl):
                if sub.type == "field_identifier":
                    fields_set.add(_node_text(sub, src_bytes))
            _apply_cpp_statement_to_vars(fdecl, src_bytes, class_qos_vars.setdefault(cname, {}), custom_presets)

    # Process each function definition cleanly with class-member QoS inheritance + isolated local vars
    fn_nodes = [n for n in _walk_ts(tree.root_node) if n.type == "function_definition"]

    def scan_subtree(root_node: Node, vars_map: Dict[str, QoSProfileSpec]) -> None:
        # Traverse children strictly in source order
        for ch in root_node.children:
            if ch.type in ("declaration", "expression_statement"):
                _apply_cpp_statement_to_vars(ch, src_bytes, vars_map, custom_presets)
            scan_subtree(ch, vars_map)

            if ch.type == "call_expression":
                span = (ch.start_byte, ch.end_byte)
                if span in seen_calls:
                    continue
                seen_calls.add(span)
                fn_expr = ch.child_by_field_name("function")
                args_list = _find_child(ch, "argument_list")
                arg_nodes = _split_arg_nodes(args_list)
                callee_txt = _node_text(fn_expr, src_bytes)

                # Determine leaf callable name (handles `create_publisher<T>` / `node->create_subscription` / `rclcpp::create_publisher`)
                leaf_fn = ""
                for candidate in _WRAPPERS_PUB | _WRAPPERS_SUB | {"Subscriber"}:
                    if re.search(rf"(?:^|::|\.|->)\s*{re.escape(candidate)}\s*(?:<|$)", callee_txt):
                        leaf_fn = candidate
                        break
                if not leaf_fn:
                    continue

                if leaf_fn in ("Subscriber",) and "message_filters" not in callee_txt:
                    continue

                kind = "publisher" if leaf_fn in _WRAPPERS_PUB else "subscriber"
                topic_node: Optional[Node] = None
                qos_node: Optional[Node] = None

                # Free function `rclcpp::create_publisher(node, topic, qos)` or RealtimePublisher(node, topic, qos)
                is_free_node_first = bool(
                    arg_nodes
                    and _extract_string_literal_from_ts(arg_nodes[0], src_bytes) is None
                    and len(arg_nodes) >= 3
                    and _extract_string_literal_from_ts(arg_nodes[1], src_bytes) is not None
                )
                if is_free_node_first:
                    topic_node = arg_nodes[1]
                    qos_node = arg_nodes[2] if len(arg_nodes) >= 3 else None
                elif len(arg_nodes) >= 2:
                    topic_node = arg_nodes[0]
                    qos_node = arg_nodes[1]
                    # Wrapper overload `create_subscription(topic, callback, qos)`
                    if kind == "subscriber" and len(arg_nodes) >= 3:
                        q_txt = _node_text(qos_node, src_bytes)
                        if "std::bind" in q_txt or qos_node.type == "lambda_expression":
                            qos_node = arg_nodes[2]

                topic_lit = _extract_string_literal_from_ts(topic_node, src_bytes)
                if not topic_lit or qos_node is None:
                    continue

                ln = ch.start_point[0] + 1
                msg_type = _extract_template_msg_type(fn_expr, src_bytes)
                qos = _parse_cpp_qos_ast(qos_node, src_bytes, vars_map, custom_presets)
                if has_qos_override_opts and len(arg_nodes) >= 3:
                    last_txt = _node_text(arg_nodes[-1], src_bytes)
                    if "Opt" in last_txt or "opt" in last_txt:
                        qos = replace(qos, qos_overridable=True)

                # Check enclosing LHS variable assignment (`pub_ = create_publisher(...)`)
                lhs_var = ""
                parent = ch.parent
                while parent is not None and parent.type not in ("compound_statement", "translation_unit"):
                    if parent.type == "assignment_expression":
                        left_n = parent.child_by_field_name("left")
                        m_var = re.search(r"(\w+)\s*$", _node_text(left_n, src_bytes))
                        if m_var:
                            lhs_var = m_var.group(1)
                        break
                    if parent.type == "init_declarator":
                        id_n = _find_child(parent, "identifier")
                        if id_n is not None:
                            lhs_var = _node_text(id_n, src_bytes)
                        break
                    parent = parent.parent

                if kind == "publisher" and qos.durability == Durability.TRANSIENT_LOCAL:
                    if lhs_var and lhs_var in file_on_change_vars:
                        qos = replace(qos, is_latched_on_change=True)

                cname = _class_from_enclosing(ch, src_bytes)
                for resolved in _resolve_topic_variants(topic_lit, cname, controller_map, remaps):
                    endpoints.append(
                        EndpointContract(
                            role=kind,
                            topic=topic_lit,
                            resolved_topic=resolved,
                            msg_type=msg_type,
                            qos=qos,
                            file_path=str(path),
                            line=ln,
                            package_name=pkg_name,
                            class_or_node=cname,
                        )
                    )

    def _apply_ctor_initializers(fn_node: Node, vars_map: Dict[str, QoSProfileSpec], custom_presets_arg: Optional[Dict[str, QoSProfileSpec]]) -> None:
        init_list = _find_child(fn_node, "field_initializer_list")
        if init_list is None:
            return
        for ch in init_list.children:
            if ch.type == "field_initializer":
                fid = _find_child(ch, "field_identifier")
                arg_l = _find_child(ch, "argument_list") or _find_child(ch, "initializer_list")
                if fid is not None and arg_l is not None:
                    fname_i = _node_text(fid, src_bytes).strip()
                    arg_txt = _node_text(arg_l, src_bytes).strip()
                    if (arg_txt.startswith("(") and arg_txt.endswith(")")) or (
                        arg_txt.startswith("{") and arg_txt.endswith("}")
                    ):
                        arg_txt = arg_txt[1:-1].strip()
                    if (
                        any(tok in arg_txt for tok in ("QoS", "qos", "rmw_qos_profile"))
                        or _INT_LITERAL_RE.match(arg_txt)
                        or fname_i in vars_map
                    ):
                        vars_map[fname_i] = _parse_cpp_qos_text(arg_txt, vars_map, custom_presets_arg)

    for fn in sorted(fn_nodes, key=lambda n: n.start_byte):
        fn_cls = _class_from_enclosing(fn, src_bytes)
        local_vars: Dict[str, QoSProfileSpec] = dict(class_qos_vars.get(fn_cls, {})) if fn_cls else {}
        _apply_ctor_initializers(fn, local_vars, custom_presets)
        scan_subtree(fn, local_vars)
        if fn_cls:
            cls_fields = declared_class_fields.get(fn_cls, set())
            member_updates = {
                k: v
                for k, v in local_vars.items()
                if (cls_fields and k in cls_fields) or k.endswith("_") or k.startswith("m_")
            }
            if member_updates:
                class_qos_vars.setdefault(fn_cls, {}).update(member_updates)

    # Also catch constructor member initializer or global calls not nested inside function bodies
    top_vars: Dict[str, QoSProfileSpec] = {}
    scan_subtree(tree.root_node, top_vars)
    endpoints.sort(key=lambda e: (e.line, e.resolved_topic))
    return endpoints


def _attr_dotted(node: ast.AST) -> str:
    parts: List[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _parse_py_qos_node(node: ast.AST, var_map: Dict[str, QoSProfileSpec]) -> QoSProfileSpec:
    name = _attr_dotted(node)
    if name in var_map:
        return var_map[name]
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return QoSProfileSpec(reliability=Reliability.RELIABLE, durability=Durability.VOLATILE, depth=node.value)
    if "qos_profile_sensor_data" in name or "SENSOR_DATA" in name:
        return QoSProfileSpec(reliability=Reliability.BEST_EFFORT, durability=Durability.VOLATILE, depth=5)
    if "SYSTEM_DEFAULT" in name or "PARAMETERS" in name:
        return QoSProfileSpec(reliability=Reliability.RELIABLE, durability=Durability.VOLATILE, depth=10)
    if isinstance(node, ast.Call):
        cname = _attr_dotted(node.func)
        if cname.endswith("QoSProfile"):
            rel = Reliability.RELIABLE
            dur = Durability.VOLATILE
            depth: Optional[int] = 10
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, int) and not isinstance(arg.value, bool):
                    depth = arg.value
                else:
                    val_s = ast.unparse(arg)
                    if "BEST_EFFORT" in val_s:
                        rel = Reliability.BEST_EFFORT
                    elif "RELIABLE" in val_s:
                        rel = Reliability.RELIABLE
                    if "TRANSIENT_LOCAL" in val_s:
                        dur = Durability.TRANSIENT_LOCAL
                    elif "VOLATILE" in val_s:
                        dur = Durability.VOLATILE
            for kw in node.keywords:
                val_s = ast.unparse(kw.value)
                if kw.arg == "reliability":
                    rel = Reliability.BEST_EFFORT if "BEST_EFFORT" in val_s else Reliability.RELIABLE
                elif kw.arg == "durability":
                    dur = Durability.TRANSIENT_LOCAL if "TRANSIENT_LOCAL" in val_s else Durability.VOLATILE
                elif kw.arg == "depth" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
                    depth = kw.value.value
            return QoSProfileSpec(reliability=rel, durability=dur, depth=depth, source_expr=ast.unparse(node))
    return QoSProfileSpec(reliability=Reliability.RELIABLE, durability=Durability.VOLATILE, depth=10)


def _iter_expr_calls(node: ast.AST) -> Iterable[ast.Call]:
    """Yield ast.Call nodes in expressions without crossing nested scope/statement boundaries."""
    stack: List[ast.AST] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(cur, ast.Call):
            yield cur
        stack.extend(reversed(list(ast.iter_child_nodes(cur))))


def _is_py_state_diff_cond(test: ast.AST) -> bool:
    """Return True only when an enclosing Python `if` condition specifically checks state change."""
    cond_txt = ast.unparse(test)
    if "None" in cond_txt or re.search(r"\b(?:time|stamp|tick|clock|dt|msec|nsec|sec)\b", cond_txt, re.IGNORECASE):
        return False
    if re.search(r"(?<![A-Za-z0-9_])(?:changed|dirty|prev|previous|last|old|cached)(?![A-Za-z0-9_])", cond_txt, re.IGNORECASE):
        return True
    # Only treat `!=` as state-change when comparing saved state / sibling variables, not Enum constants (e.g., Mode.DISABLED)
    if isinstance(test, ast.Compare) and any(isinstance(op, ast.NotEq) for op in test.ops):
        rhs = test.comparators[0] if test.comparators else None
        if rhs is not None and not isinstance(rhs, ast.Constant):
            rhs_dotted = _attr_dotted(rhs)
            rhs_leaf = rhs_dotted.split(".")[-1] if rhs_dotted else (rhs.id if isinstance(rhs, ast.Name) else "")
            is_enum_const = bool(rhs_leaf and rhs_leaf.isupper()) or (
                isinstance(rhs, ast.Attribute) and isinstance(rhs.value, ast.Name) and rhs.value.id[:1].isupper()
            )
            if not is_enum_const:
                return True
    return False


def _has_py_early_state_return(stmt: ast.stmt) -> bool:
    """Detect `if cur == self._last: return` preceding publish calls."""
    if not isinstance(stmt, ast.If):
        return False
    has_return = any(isinstance(s, ast.Return) for s in stmt.body)
    if not has_return:
        return False
    cond_txt = ast.unparse(stmt.test)
    if "None" in cond_txt or re.search(r"\b(?:mode|enable|ok|valid)\b", cond_txt, re.IGNORECASE):
        return False
    if "==" in cond_txt and re.search(r"\b(?:last|prev|previous|old|cached)\w*", cond_txt, re.IGNORECASE):
        return True
    return False


def _collect_py_on_change_publishers(tree: ast.AST) -> Set[str]:
    """Detect Python emit-on-change publisher attributes scoped strictly to guarded publish sites."""
    py_on_change: Set[str] = set()

    def walk_fn(stmts: List[ast.stmt], is_lifecycle: bool, in_diff_if: bool, saw_early_ret: bool) -> None:
        early_flag = saw_early_ret
        for stmt in stmts:
            if _has_py_early_state_return(stmt):
                early_flag = True

            if isinstance(stmt, ast.If):
                next_diff = in_diff_if or _is_py_state_diff_cond(stmt.test)
                walk_fn(stmt.body, is_lifecycle, next_diff, early_flag)
                walk_fn(stmt.orelse, is_lifecycle, in_diff_if, early_flag)
                continue
            if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
                walk_fn(stmt.body, is_lifecycle, in_diff_if, early_flag)
                if hasattr(stmt, "orelse") and stmt.orelse:
                    walk_fn(stmt.orelse, is_lifecycle, in_diff_if, early_flag)
                continue
            if isinstance(stmt, ast.Try):
                walk_fn(stmt.body, is_lifecycle, in_diff_if, early_flag)
                for h in stmt.handlers:
                    walk_fn(h.body, is_lifecycle, in_diff_if, early_flag)
                walk_fn(stmt.orelse, is_lifecycle, in_diff_if, early_flag)
                walk_fn(stmt.finalbody, is_lifecycle, in_diff_if, early_flag)
                continue

            if is_lifecycle or in_diff_if or early_flag:
                for call in _iter_expr_calls(stmt):
                    if _attr_dotted(call.func).endswith(".publish") and isinstance(call.func, ast.Attribute):
                        recv = _attr_dotted(call.func.value)
                        if recv:
                            py_on_change.add(recv)

    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            walk_fn(fn.body, fn.name in ("on_activate", "on_configure"), False, False)
    return py_on_change


def extract_python_endpoints(path: Path, remaps: Optional[Dict[str, str]] = None) -> List[EndpointContract]:
    """Extract ROS 2 rclpy publishers/subscribers in ordered function scope (supports mutations & emit-on-change)."""
    remaps = remaps or {}
    try:
        src = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src, filename=str(path))
    except (OSError, SyntaxError):
        return []

    pkg_name = _infer_package_name(path)
    endpoints: List[EndpointContract] = []
    py_on_change = _collect_py_on_change_publishers(tree)

    seen_call_spans: Set[Tuple[int, int]] = set()

    def _collect_calls_in_expr(expr: Optional[ast.AST], scope_vars: Dict[str, QoSProfileSpec], target_name: str = "") -> None:
        if expr is None:
            return
        for node in _iter_expr_calls(expr):
            fname = _attr_dotted(node.func).split(".")[-1]
            if fname not in ("create_publisher", "create_subscription"):
                continue
            span = (node.lineno, node.col_offset)
            if span in seen_call_spans:
                continue
            seen_call_spans.add(span)
            kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            msg_node = node.args[0] if len(node.args) >= 1 else kw_map.get("msg_type")
            topic_arg = node.args[1] if len(node.args) >= 2 else kw_map.get("topic")
            if msg_node is None or not (isinstance(topic_arg, ast.Constant) and isinstance(topic_arg.value, str)):
                continue
            topic = topic_arg.value
            qos_idx = 3 if fname == "create_subscription" else 2
            qos_node = kw_map.get("qos_profile") or (node.args[qos_idx] if len(node.args) > qos_idx else None)
            qos_spec = _parse_py_qos_node(qos_node, scope_vars) if qos_node is not None else QoSProfileSpec()
            if (
                fname == "create_publisher"
                and qos_spec.durability == Durability.TRANSIENT_LOCAL
                and target_name
                and target_name in py_on_change
            ):
                qos_spec = replace(qos_spec, is_latched_on_change=True)

            msg_type = _attr_dotted(msg_node)
            resolved = remaps.get(topic, topic).lstrip("/") if not topic.startswith("~/") else topic
            endpoints.append(
                EndpointContract(
                    role="publisher" if fname == "create_publisher" else "subscriber",
                    topic=topic,
                    resolved_topic=resolved,
                    msg_type=msg_type,
                    qos=qos_spec,
                    file_path=str(path),
                    line=node.lineno,
                    package_name=pkg_name,
                )
            )

    def walk_scope(stmts: List[ast.stmt], scope_vars: Dict[str, QoSProfileSpec]) -> None:
        for stmt in stmts:
            assign_target: Optional[ast.AST] = None
            assign_value: Optional[ast.AST] = None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                assign_target, assign_value = stmt.targets[0], stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                assign_target, assign_value = stmt.target, stmt.value

            tgt_dotted = ""
            if assign_target is not None and assign_value is not None:
                tgt_dotted = _attr_dotted(assign_target)
                if "." in tgt_dotted:
                    base, attr = tgt_dotted.rsplit(".", 1)
                    if base in scope_vars and attr in ("durability", "reliability", "depth"):
                        val_s = ast.unparse(assign_value)
                        cur_q = scope_vars[base]
                        if attr == "durability":
                            cur_q = replace(
                                cur_q,
                                durability=Durability.TRANSIENT_LOCAL if "TRANSIENT_LOCAL" in val_s else Durability.VOLATILE,
                            )
                        elif attr == "reliability":
                            cur_q = replace(
                                cur_q,
                                reliability=Reliability.BEST_EFFORT if "BEST_EFFORT" in val_s else Reliability.RELIABLE,
                            )
                        elif attr == "depth" and isinstance(assign_value, ast.Constant) and isinstance(assign_value.value, int):
                            cur_q = replace(cur_q, depth=assign_value.value)
                        scope_vars[base] = cur_q
                if isinstance(assign_value, ast.Call) and _attr_dotted(assign_value.func).endswith("QoSProfile"):
                    scope_vars[tgt_dotted] = _parse_py_qos_node(assign_value, scope_vars)
                elif any(p in _attr_dotted(assign_value) for p in ("qos_profile_sensor_data", "QoSPresetProfiles")):
                    scope_vars[tgt_dotted] = _parse_py_qos_node(assign_value, scope_vars)

            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                walk_scope(stmt.body, dict(scope_vars))
            elif isinstance(stmt, ast.If):
                _collect_calls_in_expr(stmt.test, scope_vars)
                walk_scope(stmt.body, dict(scope_vars))
                walk_scope(stmt.orelse, dict(scope_vars))
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                _collect_calls_in_expr(stmt.iter, scope_vars)
                walk_scope(stmt.body, scope_vars)
                walk_scope(stmt.orelse, scope_vars)
            elif isinstance(stmt, ast.While):
                _collect_calls_in_expr(stmt.test, scope_vars)
                walk_scope(stmt.body, scope_vars)
                walk_scope(stmt.orelse, scope_vars)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    _collect_calls_in_expr(item.context_expr, scope_vars)
                walk_scope(stmt.body, scope_vars)
            elif isinstance(stmt, ast.Try):
                walk_scope(stmt.body, scope_vars)
                for h in stmt.handlers:
                    walk_scope(h.body, scope_vars)
                walk_scope(stmt.orelse, scope_vars)
                walk_scope(stmt.finalbody, scope_vars)
            else:
                _collect_calls_in_expr(stmt, scope_vars, target_name=tgt_dotted)

    walk_scope(tree.body, {})
    return endpoints


def _find_xml_line(lines: List[str], token: str, fallback: int = 1) -> int:
    if not token:
        return fallback
    for idx, line in enumerate(lines, 1):
        if token in line:
            return idx
    return fallback


def _norm_msg_leaf(msg_type: str) -> str:
    if not msg_type:
        return ""
    leaf = msg_type.replace(".", "::").split("::")[-1]
    return re.sub(r"[^a-z0-9]", "", leaf.lower())


def check_dds_xml_profiles(
    xml_files: Iterable[Path],
    endpoints: Optional[Iterable[EndpointContract]] = None,
) -> List[ContractFinding]:
    """Verify FastDDS/CycloneDDS XML QoS across all XML files AND against extracted C++/Python endpoints."""
    findings: List[ContractFinding] = []
    # Merge writers and readers across ALL XML files in the workspace
    writers: Dict[str, List[Tuple[str, str, str, Path, int]]] = {}
    readers: Dict[str, List[Tuple[str, str, str, Path, int]]] = {}

    for xf in xml_files:
        if xf.name.lower() in ("package.xml", "cmakelists.txt"):
            continue
        try:
            text = xf.read_text(encoding="utf-8", errors="replace")
            if not any(tok in text for tok in ("<data_writer", "<data_reader", "<CycloneDDS", "<profiles", "<publisher", "<subscriber")):
                continue
            if re.search(r"<!(?:DOCTYPE|ENTITY)\b", text, re.IGNORECASE):
                continue
            root = ET.fromstring(text)
        except (OSError, ET.ParseError):
            continue

        raw_lines = text.splitlines()

        # 1) CycloneDDS participant discovery advisory
        if root.tag.split("}")[-1].lower() == "cyclonedds" or any(
            el.tag.split("}")[-1].lower() == "cyclonedds" for el in root.iter()
        ):
            multicast_disabled = False
            multicast_line = 1
            has_peer = False
            for el in root.iter():
                et_name = el.tag.split("}")[-1].lower()
                if et_name == "allowmulticast" and (el.text or "").strip().lower() == "false":
                    multicast_disabled = True
                    multicast_line = _find_xml_line(raw_lines, "AllowMulticast", fallback=1)
                elif et_name == "peer" and (el.attrib.get("address") or el.attrib.get("Address") or (el.text or "").strip()):
                    has_peer = True
            if multicast_disabled and not has_peer:
                findings.append(
                    ContractFinding(
                        rule_id="PRO-QOS005",
                        severity=Severity.LOW,
                        domain=ContractDomain.DDS_QOS,
                        file_path=str(xf),
                        line=multicast_line,
                        message=(
                            "CycloneDDS `<AllowMulticast>false</AllowMulticast>` has no inline "
                            "`<Discovery><Peers><Peer address=.../></Peers></Discovery>` in this XML file. "
                            "Ensure peers are injected via XML fragments or runtime environment."
                        ),
                        suggestion="Define `<Peer address=\"...\"/>` endpoints under `<Discovery><Peers>` unless supplied externally.",
                        compliance_clauses=_TRACE_QOS_CLAUSES,
                    )
                )

        # 2) FastDDS / CycloneDDS profile collection (global across workspace XMLs)
        for tag_name in ("data_writer", "data_reader", "publisher", "subscriber"):
            for elem in root.iter():
                if elem.tag.split("}")[-1].lower() != tag_name:
                    continue
                topic = ""
                rel = "RELIABLE"
                dur = "VOLATILE"
                prof_name = elem.attrib.get("profile_name", "")
                if prof_name.startswith("/"):
                    topic = prof_name
                for sub in elem.iter():
                    st = sub.tag.split("}")[-1].lower()
                    if st == "topic" and sub.attrib.get("name"):
                        topic = sub.attrib["name"].strip()
                    elif st in ("name", "topicname") and sub.text and not topic:
                        topic = sub.text.strip()
                    elif st == "reliability":
                        for c in sub:
                            if c.tag.split("}")[-1].lower() == "kind" and c.text:
                                rel = c.text.strip().upper()
                    elif st == "durability":
                        for c in sub:
                            if c.tag.split("}")[-1].lower() == "kind" and c.text:
                                dur = c.text.strip().upper()

                tag_ln = _find_xml_line(raw_lines, f"<{tag_name}", 1)
                ln = tag_ln
                search_token = prof_name or topic
                if search_token:
                    for rel_idx, rline in enumerate(raw_lines[tag_ln - 1 :], tag_ln):
                        if search_token in rline:
                            ln = rel_idx
                            break
                entry = (rel, dur, prof_name, xf, ln)
                if topic:
                    norm_t = topic.lstrip("/")
                    if tag_name in ("data_writer", "publisher"):
                        writers.setdefault(norm_t, []).append(entry)
                    else:
                        readers.setdefault(norm_t, []).append(entry)

    # Cross-file XML-to-XML checks
    for topic in sorted(set(writers) & set(readers)):
        for w_rel, w_dur, w_prof, w_xf, w_ln in writers[topic]:
            for r_rel, r_dur, r_prof, r_xf, r_ln in readers[topic]:
                if "BEST_EFFORT" in w_rel and "RELIABLE" in r_rel:
                    findings.append(
                        ContractFinding(
                            rule_id="PRO-QOS005",
                            severity=Severity.CRITICAL,
                            domain=ContractDomain.DDS_QOS,
                            file_path=str(r_xf),
                            line=r_ln,
                            peer_location=f"{w_xf}:{w_ln}",
                            message=(
                                f"DDS XML profile mismatch on `{topic}`: writer `{w_prof or 'default'}` offers "
                                f"`BEST_EFFORT`, but reader `{r_prof or 'default'}` requests `RELIABLE`."
                            ),
                            suggestion="Set reader reliability to `BEST_EFFORT` or upgrade writer to `RELIABLE`.",
                            compliance_clauses=_TRACE_QOS_CLAUSES,
                        )
                    )
                if "VOLATILE" in w_dur and "TRANSIENT_LOCAL" in r_dur:
                    findings.append(
                        ContractFinding(
                            rule_id="PRO-QOS005",
                            severity=Severity.HIGH,
                            domain=ContractDomain.DDS_QOS,
                            file_path=str(r_xf),
                            line=r_ln,
                            peer_location=f"{w_xf}:{w_ln}",
                            message=(
                                f"DDS XML durability mismatch on `{topic}`: writer offers `VOLATILE`, "
                                f"but reader requests `TRANSIENT_LOCAL`."
                            ),
                            suggestion="Match durability policy (`TRANSIENT_LOCAL` on writer or `VOLATILE` on reader).",
                            compliance_clauses=_TRACE_QOS_CLAUSES,
                        )
                    )

    # Cross-check XML profile overrides against C++/Python endpoints on matching topics (PRO-QOS005)
    for ep in (endpoints or ()):
        tkey = ep.resolved_topic.lstrip("/")
        if ep.role == "subscriber" and ep.qos.reliability == Reliability.RELIABLE:
            for w_rel, _wd, w_prof, w_xf, w_ln in writers.get(tkey, []):
                if "BEST_EFFORT" in w_rel:
                    findings.append(
                        ContractFinding(
                            rule_id="PRO-QOS005",
                            severity=Severity.CRITICAL,
                            domain=ContractDomain.DDS_QOS,
                            file_path=ep.file_path,
                            line=ep.line,
                            peer_location=f"{w_xf}:{w_ln}",
                            message=(
                                f"XML writer profile `{w_prof or tkey}` (`BEST_EFFORT`) conflicts with code subscriber "
                                f"(`RELIABLE`) on topic `{ep.topic}`."
                            ),
                            suggestion=f"Align DDS XML writer QoS and node subscriber QoS on topic `{ep.topic}`.",
                            compliance_clauses=_TRACE_QOS_CLAUSES,
                        )
                    )
        if ep.role == "publisher" and ep.qos.durability == Durability.VOLATILE:
            for _wr, r_dur, r_prof, r_xf, r_ln in readers.get(tkey, []):
                if "TRANSIENT_LOCAL" in r_dur:
                    findings.append(
                        ContractFinding(
                            rule_id="PRO-QOS005",
                            severity=Severity.HIGH,
                            domain=ContractDomain.DDS_QOS,
                            file_path=ep.file_path,
                            line=ep.line,
                            peer_location=f"{r_xf}:{r_ln}",
                            message=(
                                f"XML reader profile `{r_prof or tkey}` requests `TRANSIENT_LOCAL`, conflicting with "
                                f"`VOLATILE` code publisher on topic `{ep.topic}`."
                            ),
                            suggestion="Upgrade code publisher to `transient_local()` or align XML reader durability.",
                            compliance_clauses=_TRACE_QOS_CLAUSES,
                        )
                    )

    return findings


def verify_dds_qos_contracts(
    cpp_files: Iterable[Path],
    py_files: Iterable[Path],
    yaml_files: Iterable[Path],
    xml_files: Iterable[Path],
    remaps: Optional[Dict[str, str]] = None,
    preextracted_endpoints: Optional[List[EndpointContract]] = None,
) -> Tuple[List[ContractFinding], int]:
    """Run static cross-node DDS QoS verification across C++, Python AST, controller YAML, and XML."""
    remaps = remaps or {}
    if preextracted_endpoints is not None:
        endpoints: List[EndpointContract] = []
        for ep in preextracted_endpoints:
            if ep.topic in remaps:
                r = remaps[ep.topic]
                norm = r.lstrip("/") if not r.startswith("~/") else r
                endpoints.append(replace(ep, resolved_topic=norm))
            else:
                endpoints.append(ep)
    else:
        cpp_list = list(cpp_files)
        controller_map = _extract_controller_instance_map(yaml_files)
        custom_presets = _extract_custom_cpp_qos_presets(cpp_list)
        endpoints = []
        for cf in cpp_list:
            endpoints.extend(
                extract_cpp_endpoints(
                    cf,
                    controller_map=controller_map,
                    remaps=remaps,
                    custom_presets=custom_presets,
                )
            )
        for pf in py_files:
            endpoints.extend(extract_python_endpoints(pf, remaps=remaps))

    by_topic: Dict[str, List[EndpointContract]] = {}
    for ep in endpoints:
        key = f"{ep.class_or_node}::{ep.resolved_topic}" if ep.resolved_topic.startswith("~/") else ep.resolved_topic
        by_topic.setdefault(key, []).append(ep)

    findings: List[ContractFinding] = []
    seen: Set[Tuple[str, str, int, str, int]] = set()

    for topic, eps in sorted(by_topic.items()):
        pubs = [e for e in eps if e.role == "publisher"]
        subs = [e for e in eps if e.role == "subscriber"]
        if not pubs or not subs:
            continue
        is_bare_single = "/" not in topic and not topic.startswith("~/")
        for pub in pubs:
            for sub in subs:
                # Avoid cross-package FPs on unrelated bare relative names ("scan", "input") unless explicit `/` or same pkg
                if (
                    is_bare_single
                    and pub.package_name
                    and sub.package_name
                    and pub.package_name != sub.package_name
                ):
                    continue
                # Respect message type identity when both sides declare one
                p_msg = _norm_msg_leaf(pub.msg_type)
                s_msg = _norm_msg_leaf(sub.msg_type)
                if p_msg and s_msg and p_msg != s_msg:
                    continue

                if pub.qos.reliability == Reliability.BEST_EFFORT and sub.qos.reliability == Reliability.RELIABLE:
                    k = ("PRO-QOS001", sub.file_path, sub.line, pub.file_path, pub.line)
                    if k not in seen:
                        seen.add(k)
                        findings.append(
                            ContractFinding(
                                rule_id="PRO-QOS001",
                                severity=Severity.CRITICAL,
                                domain=ContractDomain.DDS_QOS,
                                file_path=sub.file_path,
                                line=sub.line,
                                peer_location=f"{pub.file_path}:{pub.line}",
                                message=(
                                    f"DDS RxO Reliability mismatch on topic `{topic}`: subscriber requests `RELIABLE`, "
                                    f"but publisher ({Path(pub.file_path).name}:{pub.line}) offers `BEST_EFFORT`. "
                                    "DDS will refuse to match endpoints."
                                ),
                                suggestion="Lower subscriber reliability to `SensorDataQoS()`/`.best_effort()` or make publisher `RELIABLE`.",
                                compliance_clauses=_TRACE_QOS_CLAUSES,
                            )
                        )

                if pub.qos.durability == Durability.VOLATILE and sub.qos.durability == Durability.TRANSIENT_LOCAL:
                    k = ("PRO-QOS003", sub.file_path, sub.line, pub.file_path, pub.line)
                    if k not in seen:
                        seen.add(k)
                        findings.append(
                            ContractFinding(
                                rule_id="PRO-QOS003",
                                severity=Severity.HIGH,
                                domain=ContractDomain.DDS_QOS,
                                file_path=sub.file_path,
                                line=sub.line,
                                peer_location=f"{pub.file_path}:{pub.line}",
                                message=(
                                    f"DDS RxO Durability mismatch on topic `{topic}`: subscriber requests `TRANSIENT_LOCAL`, "
                                    f"but publisher ({Path(pub.file_path).name}:{pub.line}) offers `VOLATILE`."
                                ),
                                suggestion="Use `VOLATILE` on the subscriber or enable `transient_local()` on the publisher.",
                                compliance_clauses=_TRACE_QOS_CLAUSES,
                            )
                        )

                if (
                    pub.qos.durability == Durability.TRANSIENT_LOCAL
                    and pub.qos.is_latched_on_change
                    and sub.qos.durability == Durability.VOLATILE
                ):
                    k = ("PRO-QOS002", sub.file_path, sub.line, pub.file_path, pub.line)
                    if k not in seen:
                        seen.add(k)
                        override_note = (
                            " (Note: endpoint enables qos_overriding_options; launch qos_overrides can alter runtime QoS.)"
                            if (pub.qos.qos_overridable or sub.qos.qos_overridable)
                            else ""
                        )
                        findings.append(
                            ContractFinding(
                                rule_id="PRO-QOS002",
                                severity=Severity.HIGH,
                                domain=ContractDomain.DDS_QOS,
                                file_path=sub.file_path,
                                line=sub.line,
                                peer_location=f"{pub.file_path}:{pub.line}",
                                message=(
                                    f"Latched-on-change state loss on `{topic}`: publisher ({Path(pub.file_path).name}:{pub.line}) "
                                    f"is `TRANSIENT_LOCAL` and emits only on change, while subscriber uses `VOLATILE` "
                                    f"(`{sub.qos.source_expr or 'default'}`). Late-joining subscribers permanently miss the latched state."
                                ),
                                suggestion=(
                                    "Configure subscriber QoS with `.transient_local().reliable()` so DDS delivers the latched state on connect."
                                    + override_note
                                ),
                                compliance_clauses=_TRACE_QOS_CLAUSES,
                            )
                        )

    findings.extend(check_dds_xml_profiles(xml_files, endpoints=endpoints))
    return findings, len(endpoints)

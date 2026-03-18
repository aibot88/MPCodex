from __future__ import annotations

import re
from collections import defaultdict
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .models import (
    CRBPDescription,
    Endpoint,
    Evidence,
    JavaFacts,
    JavaGuard,
    MapperCallsite,
    MapperMethod,
    MapperParam,
    SourceScan,
)
from .source_scan import iter_code_files


PACKAGE_RE = re.compile(r"^\s*package\s+([\w\.]+)\s*[;]", re.M)
IMPORT_RE = re.compile(r"^\s*import\s+([\w\.]+)\s*[;]", re.M)
CLASS_RE = re.compile(r"\b(?:class|interface)\s+([A-Za-z_]\w*)\b")
INTERFACE_RE = re.compile(r"\binterface\s+([A-Za-z_]\w*)\b")
FIELD_RE = re.compile(
    r"^\s*(?:private|protected|public)?\s*(?:final\s+)?(?:static\s+)?([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*(?:=|;)",
    re.M,
)
JAVA_METHOD_RE = re.compile(
    r"^\s*(?:public|protected|private|default|static|final|synchronized|abstract|native|\s)+[\w<>,\[\]@\.\?\s]+\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:throws\s+[^\{]+)?[;\{]?\s*$",
    re.M,
)
KOTLIN_METHOD_RE = re.compile(r"^\s*fun\s+([A-Za-z_]\w*)\s*\(([^)]*)\)", re.M)
ASSIGN_RE = re.compile(r"(?:[A-Za-z_][\w<>\[\],\s]*\s+)?([A-Za-z_]\w*)\s*=\s*([^;]+);")
CALL_RE = re.compile(r"([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\((.*)\)\s*;")
GETTER_RE = re.compile(r"\.\s*(get|is)([A-Z][A-Za-z0-9_]*)\s*\(")
IF_RE = re.compile(r"\bif\s*\((.*)\)")
RETURN_RE = re.compile(r"\breturn\s+([^;]+);")
PARAM_ALIAS_RE = re.compile(r'@(?:[\w\.]+\.)?Param\s*\(\s*"([^"]+)"\s*\)')
JAVA_PARAM_NAME_RE = re.compile(r"([A-Za-z_]\w*)\s*$")
KOTLIN_PARAM_RE = re.compile(r"([A-Za-z_]\w*)\s*:\s*([A-Za-z_][\w<>\.]*)")
CTRL_RE = re.compile(r"@\s*(?:RestController|Controller)\b")
REQ_MAP_RE = re.compile(r"@\s*(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*(\((.*)\))?")
QUOTED_RE = re.compile(r'"([^"]+)"')
REQ_METHOD_RE = re.compile(r"RequestMethod\.(GET|POST|PUT|DELETE|PATCH)")
SESSION_HINTS = (
    "session",
    "token",
    "security",
    "principal",
    "loginuser",
    "currentuser",
    "authentication",
    "subject",
    "securityutils",
    "stputil",
    "saholder",
)
GUARD_HINTS = (
    "preauthorize",
    "requirespermissions",
    "requiresroles",
    "hasrole",
    "haspermission",
    "checkpermission",
    "datascope",
    "isadmin",
)


class _MethodScope:
    def __init__(self, name: str, line: int, params: Sequence[str]) -> None:
        self.name = name
        self.line = line
        self.params = list(params)


def analyze_java_sources(scan: SourceScan) -> JavaFacts:
    facts = JavaFacts()
    facts.mapper_methods = _collect_mapper_methods(scan)
    namespace_by_simple = _namespace_by_simple_name(facts.mapper_methods)
    facts.mapper_callsites = defaultdict(list)

    for file_path in iter_code_files(scan):
        text = scan.file_texts.get(file_path, "")
        lines = text.splitlines()
        field_types = _extract_field_types(text)
        package = _package_name(text)
        imports = _imports(text)

        _collect_endpoints(file_path, lines, facts)
        _collect_seed_descriptions(file_path, lines, facts)
        _collect_callsites(
            file_path=file_path,
            lines=lines,
            field_types=field_types,
            package=package,
            imports=imports,
            namespace_by_simple=namespace_by_simple,
            facts=facts,
        )

    _expand_alias_links(facts)
    _populate_guard_evidence(facts, scan)
    _bind_mapper_params(facts)
    return facts


def _collect_mapper_methods(scan: SourceScan) -> Dict[str, MapperMethod]:
    methods: Dict[str, MapperMethod] = {}
    for file_path in iter_code_files(scan):
        text = scan.file_texts.get(file_path, "")
        if not INTERFACE_RE.search(text):
            continue
        package = _package_name(text)
        interface_match = INTERFACE_RE.search(text)
        if not interface_match:
            continue
        interface_name = interface_match.group(1)
        namespace = f"{package}.{interface_name}" if package else interface_name
        for match in JAVA_METHOD_RE.finditer(text):
            name = match.group(1)
            params = _parse_java_params(match.group(2) or "")
            key = f"{namespace}#{name}"
            methods[key] = MapperMethod(namespace=namespace, name=name, file=file_path, line=_line_number(text, match.start()), params=params)
        for match in KOTLIN_METHOD_RE.finditer(text):
            name = match.group(1)
            params = _parse_kotlin_params(match.group(2) or "")
            key = f"{namespace}#{name}"
            methods[key] = MapperMethod(namespace=namespace, name=name, file=file_path, line=_line_number(text, match.start()), params=params)
    return methods


def _collect_endpoints(file_path: str, lines: Sequence[str], facts: JavaFacts) -> None:
    if not any(CTRL_RE.search(line) for line in lines):
        return
    class_name = "UnknownController"
    class_path = ""
    pending_annotations: List[str] = []
    brace_depth = 0
    for index, line in enumerate(lines):
        stripped = line.strip()
        class_match = CLASS_RE.search(line)
        if class_match and "class" in line:
            class_name = class_match.group(1)
        if stripped.startswith("@"):
            pending_annotations.append(stripped)
            if CTRL_RE.search(stripped):
                continue
        if stripped and "class" in stripped and pending_annotations:
            mapping = _parse_mapping(pending_annotations)
            if mapping:
                class_path = mapping[1]
            pending_annotations = []
        method_name, params = _method_signature(stripped)
        if not method_name:
            brace_depth += line.count("{") - line.count("}")
            continue
        mapping = _parse_mapping(pending_annotations)
        annotations = list(pending_annotations)
        pending_annotations = []
        if not mapping:
            brace_depth += line.count("{") - line.count("}")
            continue
        end_index = _find_block_end(lines, index)
        body_text = "\n".join(lines[index : end_index + 1])
        http_method, method_path = mapping
        full_path = _join_path(class_path, method_path)
        facts.endpoints.append(
            Endpoint(
                file=file_path,
                line=index + 1,
                class_name=class_name,
                method_name=method_name,
                http_method=http_method,
                path=full_path,
                params=params,
                annotations=annotations,
                body_text=body_text,
            )
        )
        brace_depth += line.count("{") - line.count("}")


def _collect_seed_descriptions(file_path: str, lines: Sequence[str], facts: JavaFacts) -> None:
    scopes = _line_to_scope(lines)
    seed_vars: Dict[str, str] = {}
    for index, line in enumerate(lines, start=1):
        lowered = line.lower()
        scope = scopes.get(index)
        match = ASSIGN_RE.search(line)
        if match:
            lhs = match.group(1)
            rhs = match.group(2)
            principal_attr = _principal_from_expression(rhs, seed_vars)
            if principal_attr:
                desc = facts.descriptions.setdefault(principal_attr, CRBPDescription(principal_attr=principal_attr))
                desc.variables.add(lhs)
                if scope:
                    desc.params.update(scope.params)
                desc.evidence.append(Evidence(file=file_path, line=index, kind="code", detail=line.strip()))
                seed_vars[lhs] = principal_attr
                facts.param_to_property.setdefault(lhs, set()).add(principal_attr)
        if any(hint in lowered for hint in SESSION_HINTS):
            for getter_attr in _getter_attrs(line):
                desc = facts.descriptions.setdefault(getter_attr, CRBPDescription(principal_attr=getter_attr))
                desc.evidence.append(Evidence(file=file_path, line=index, kind="code", detail=line.strip()))
                if scope:
                    desc.params.update(scope.params)
        if_match = IF_RE.search(line)
        if if_match:
            expression = if_match.group(1)
            for principal_attr in _attrs_in_text(expression, facts.descriptions, seed_vars):
                facts.guards.append(JavaGuard(principal_attr=principal_attr, file=file_path, line=index, expression=expression.strip()))
        return_match = RETURN_RE.search(line)
        if return_match:
            token = _tail_identifier(return_match.group(1))
            if token and token in seed_vars:
                desc = facts.descriptions.setdefault(seed_vars[token], CRBPDescription(principal_attr=seed_vars[token]))
                desc.returns.add(token)
                desc.evidence.append(Evidence(file=file_path, line=index, kind="code", detail=line.strip()))


def _collect_callsites(
    file_path: str,
    lines: Sequence[str],
    field_types: Dict[str, str],
    package: str,
    imports: Dict[str, str],
    namespace_by_simple: Dict[str, Set[str]],
    facts: JavaFacts,
) -> None:
    seed_lookup = _seed_lookup(facts)
    for index, line in enumerate(lines, start=1):
        match = CALL_RE.search(line)
        if not match:
            continue
        receiver = match.group(1)
        method_name = match.group(2)
        args = _split_args(match.group(3))
        receiver_type = field_types.get(receiver, receiver)
        namespaces = _resolve_receiver_namespaces(receiver_type, package, imports, namespace_by_simple)
        key_candidates = [f"{namespace}#{method_name}" for namespace in namespaces]
        callsite = MapperCallsite(
            file=file_path,
            line=index,
            receiver=receiver,
            method_name=method_name,
            args=args,
            receiver_types=namespaces,
        )
        if key_candidates:
            for key in key_candidates:
                facts.mapper_callsites.setdefault(key, []).append(callsite)
        for arg in args:
            token = _tail_identifier(arg)
            if token and token in seed_lookup:
                for principal_attr in sorted(seed_lookup[token]):
                    desc = facts.descriptions.setdefault(principal_attr, CRBPDescription(principal_attr=principal_attr))
                    desc.callsites.append(f"{file_path}:{index} {receiver}.{method_name}({', '.join(args)})")
                    desc.evidence.append(Evidence(file=file_path, line=index, kind="code", detail=line.strip()))


def _expand_alias_links(facts: JavaFacts) -> None:
    changed = True
    while changed:
        changed = False
        for desc in facts.descriptions.values():
            for variable in list(desc.variables):
                if variable not in facts.param_to_property:
                    facts.param_to_property[variable] = set([desc.principal_attr])
                elif desc.principal_attr not in facts.param_to_property[variable]:
                    facts.param_to_property[variable].add(desc.principal_attr)
                    changed = True


def _populate_guard_evidence(facts: JavaFacts, scan: SourceScan) -> None:
    for endpoint in facts.endpoints:
        blob = "\n".join(endpoint.annotations) + "\n" + endpoint.body_text
        lowered = blob.lower()
        if not any(hint in lowered for hint in GUARD_HINTS):
            continue
        for principal_attr in facts.descriptions.keys():
            if principal_attr.lower() in lowered:
                facts.guards.append(
                    JavaGuard(
                        principal_attr=principal_attr,
                        file=endpoint.file,
                        line=endpoint.line,
                        expression="annotation/body security guard",
                        guard_type="annotation",
                    )
                )


def _bind_mapper_params(facts: JavaFacts) -> None:
    seed_lookup = _seed_lookup(facts)
    for key, mapper in facts.mapper_methods.items():
        for callsite in facts.mapper_callsites.get(key, []):
            for param in mapper.params:
                if param.index >= len(callsite.args):
                    continue
                token = _tail_identifier(callsite.args[param.index])
                if not token:
                    continue
                principal_attrs = seed_lookup.get(token, set())
                if not principal_attrs:
                    continue
                alias_names = set([param.name]) | set(param.aliases)
                for principal_attr in sorted(principal_attrs):
                    if not _is_semantically_compatible(principal_attr, token):
                        continue
                    for alias_name in alias_names:
                        facts.param_to_property.setdefault(alias_name, set()).add(principal_attr)
                        facts.param_to_property.setdefault(alias_name.split(".")[-1], set()).add(principal_attr)
                    facts.param_to_property.setdefault(token, set()).add(principal_attr)


def _principal_from_expression(expr: str, seed_vars: Dict[str, str]) -> Optional[str]:
    for getter_attr in _getter_attrs(expr):
        return getter_attr
    lowered = expr.lower()
    if any(hint in lowered for hint in SESSION_HINTS):
        for candidate in _identifier_candidates(expr):
            if _looks_like_principal(candidate):
                return candidate
        if "userid" in lowered:
            return "userId"
    for variable, principal_attr in seed_vars.items():
        if re.search(r"\b{}\b".format(re.escape(variable)), expr):
            return principal_attr
    return None


def _getter_attrs(text: str) -> List[str]:
    attrs: List[str] = []
    for _, tail in GETTER_RE.findall(text):
        attr = tail[0].lower() + tail[1:]
        if attr:
            attrs.append(attr)
    return attrs


def _attrs_in_text(text: str, descriptions: Dict[str, CRBPDescription], seed_vars: Dict[str, str]) -> Set[str]:
    attrs: Set[str] = set()
    lowered = text.lower()
    for principal_attr in descriptions.keys():
        if principal_attr.lower() in lowered:
            attrs.add(principal_attr)
    for variable, principal_attr in seed_vars.items():
        if re.search(r"\b{}\b".format(re.escape(variable)), text):
            attrs.add(principal_attr)
    return attrs


def _seed_lookup(facts: JavaFacts) -> Dict[str, Set[str]]:
    lookup: Dict[str, Set[str]] = defaultdict(set)
    for principal_attr, desc in facts.descriptions.items():
        lookup[principal_attr].add(principal_attr)
        for variable in desc.variables:
            lookup[variable].add(principal_attr)
        for param in desc.params:
            lookup[param].add(principal_attr)
        for ret in desc.returns:
            lookup[ret].add(principal_attr)
    return lookup


def _is_semantically_compatible(left: str, right: str) -> bool:
    left_norm = _normalize_name(left)
    right_norm = _normalize_name(right)
    if not left_norm or not right_norm:
        return False
    left_lower = left_norm.lower()
    right_lower = right_norm.lower()
    if left_lower == right_lower:
        return True
    if left_lower in right_lower or right_lower in left_lower:
        return True
    left_terms = _name_terms(left_norm)
    right_terms = _name_terms(right_norm)
    return bool(left_terms and right_terms and (left_terms & right_terms))


def _normalize_name(value: str) -> str:
    token = (value or "").strip()
    if "." in token:
        token = token.rsplit(".", 1)[-1]
    return "".join(ch for ch in token if ch.isalnum() or ch == "_")


def _name_terms(value: str) -> Set[str]:
    snake_like = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value).lower()
    parts = [part for part in re.split(r"[_\W]+", snake_like) if part]
    stopwords = {"id", "ids", "key", "code", "no", "num", "value", "param", "arg", "dto", "vo", "pojo"}
    return {part for part in parts if part not in stopwords}


def _package_name(text: str) -> str:
    match = PACKAGE_RE.search(text)
    return (match.group(1) if match else "").strip()


def _imports(text: str) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for imported in IMPORT_RE.findall(text):
        simple = imported.rsplit(".", 1)[-1]
        result[simple] = imported
    return result


def _extract_field_types(text: str) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for type_name, field_name in FIELD_RE.findall(text):
        result[field_name] = type_name
    return result


def _namespace_by_simple_name(mapper_methods: Dict[str, MapperMethod]) -> Dict[str, Set[str]]:
    result: Dict[str, Set[str]] = defaultdict(set)
    for key, mapper in mapper_methods.items():
        simple = mapper.namespace.rsplit(".", 1)[-1]
        result[simple].add(mapper.namespace)
    return result


def _resolve_receiver_namespaces(
    receiver_type: str,
    package: str,
    imports: Dict[str, str],
    namespace_by_simple: Dict[str, Set[str]],
) -> Set[str]:
    result: Set[str] = set()
    if receiver_type in namespace_by_simple:
        result.update(namespace_by_simple[receiver_type])
    if receiver_type in imports:
        result.add(imports[receiver_type])
    if package:
        result.add(f"{package}.{receiver_type}")
    return set(item for item in result if item)


def _parse_java_params(raw: str) -> List[MapperParam]:
    params: List[MapperParam] = []
    items = _split_args(raw)
    for index, item in enumerate(items):
        if not item.strip():
            continue
        aliases = set(PARAM_ALIAS_RE.findall(item))
        name_match = JAVA_PARAM_NAME_RE.search(item.strip())
        if not name_match:
            continue
        params.append(MapperParam(name=name_match.group(1), index=index, aliases=aliases))
    return params


def _parse_kotlin_params(raw: str) -> List[MapperParam]:
    params: List[MapperParam] = []
    items = _split_args(raw)
    for index, item in enumerate(items):
        match = KOTLIN_PARAM_RE.search(item.strip())
        if not match:
            continue
        params.append(MapperParam(name=match.group(1), index=index, aliases=set()))
    return params


def _split_args(raw: str) -> List[str]:
    args: List[str] = []
    current = []
    depth = 0
    for char in raw:
        if char == "," and depth == 0:
            item = "".join(current).strip()
            if item:
                args.append(item)
            current = []
            continue
        if char in "(<[":
            depth += 1
        elif char in ")>]":
            depth = max(0, depth - 1)
        current.append(char)
    tail = "".join(current).strip()
    if tail:
        args.append(tail)
    return args


def _line_number(text: str, offset: int) -> int:
    return text[:offset].count("\n") + 1


def _method_signature(line: str) -> Tuple[str, List[str]]:
    java_match = re.match(
        r"^\s*(?:public|protected|private|default|static|final|synchronized|abstract|native|\s)+[\w<>,\[\]@\.\?\s]+\s+([A-Za-z_]\w*)\s*\(([^)]*)\)",
        line,
    )
    if java_match:
        return java_match.group(1), _method_param_names(java_match.group(2))
    kotlin_match = re.match(r"^\s*fun\s+([A-Za-z_]\w*)\s*\(([^)]*)\)", line)
    if kotlin_match:
        return kotlin_match.group(1), _method_param_names(kotlin_match.group(2))
    return "", []


def _method_param_names(raw: str) -> List[str]:
    names: List[str] = []
    for item in _split_args(raw):
        item = item.strip()
        kotlin_match = KOTLIN_PARAM_RE.search(item)
        if kotlin_match:
            names.append(kotlin_match.group(1))
            continue
        java_match = JAVA_PARAM_NAME_RE.search(item)
        if java_match:
            names.append(java_match.group(1))
    return names


def _find_block_end(lines: Sequence[str], start_index: int) -> int:
    depth = 0
    opened = False
    for index in range(start_index, len(lines)):
        depth += lines[index].count("{")
        if "{" in lines[index]:
            opened = True
        depth -= lines[index].count("}")
        if opened and depth <= 0:
            return index
    return start_index


def _parse_mapping(annotations: Sequence[str]) -> Optional[Tuple[str, str]]:
    http_method = "GET"
    path = ""
    for annotation in annotations:
        match = REQ_MAP_RE.search(annotation)
        if not match:
            continue
        name = match.group(1)
        args_blob = match.group(3) or ""
        quoted = QUOTED_RE.findall(args_blob)
        if quoted:
            path = quoted[0]
        if name != "RequestMapping":
            http_method = name.replace("Mapping", "").upper()
            return http_method, path
        req_method = REQ_METHOD_RE.search(args_blob)
        if req_method:
            http_method = req_method.group(1)
        return http_method, path
    return None


def _join_path(class_path: str, method_path: str) -> str:
    left = (class_path or "").strip()
    right = (method_path or "").strip()
    if not left and not right:
        return "/"
    if left and not left.startswith("/"):
        left = "/" + left
    if right and not right.startswith("/"):
        right = "/" + right
    joined = (left.rstrip("/") + "/" + right.lstrip("/")).replace("//", "/")
    return joined if joined else "/"


def _line_to_scope(lines: Sequence[str]) -> Dict[int, _MethodScope]:
    scopes: Dict[int, _MethodScope] = {}
    active: Optional[_MethodScope] = None
    depth = 0
    for index, line in enumerate(lines, start=1):
        method_name, params = _method_signature(line.strip())
        if method_name:
            active = _MethodScope(method_name, index, params)
        if active:
            scopes[index] = active
        depth += line.count("{")
        depth -= line.count("}")
        if active and depth <= 0 and "}" in line:
            active = None
    return scopes


def _tail_identifier(expr: str) -> Optional[str]:
    matches = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", expr)
    return matches[-1] if matches else None


def _identifier_candidates(expr: str) -> List[str]:
    return [token for token in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", expr) if _looks_like_principal(token)]


def _looks_like_principal(token: str) -> bool:
    lowered = token.lower()
    markers = ("tenant", "role", "group", "org", "dept", "user", "member", "owner", "dict")
    return any(marker in lowered for marker in markers) and (lowered.endswith("id") or lowered.endswith("ids") or lowered.endswith("code"))

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from collections import defaultdict
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .models import (
    CRBPItem,
    CEIItem,
    ERGGraph,
    Endpoint,
    Evidence,
    JavaFacts,
    MapperCallsite,
    MRBPCDataflow,
    MRBPCEndpointResult,
    RBPItem,
    ReBACPair,
    SQLStatement,
)
from .reviewer import ReviewerClient


PLACEHOLDER_RE = re.compile(r"[#$@]\{([\w\.]+)")
ADMIN_GUARD_RE = re.compile(r"(admin|super|allpermission|hasrole\s*\(|requiresroles|preauthorize)", re.I)
FIELD_RE = re.compile(
    r"^\s*(?:private|protected|public)?\s*(?:final\s+)?(?:static\s+)?([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*(?:=|;)",
    re.M,
)
CLASS_RE = re.compile(r"\b(?:class|interface)\s+([A-Za-z_]\w*)\b")
METHOD_SIG_RE = re.compile(
    r"^\s*(?:public|protected|private|default|static|final|synchronized|abstract|native|\s)+[\w<>,\[\]@\.\?\s]+\s+([A-Za-z_]\w*)\s*\(([^)]*)\)"
)
DOT_CALL_RE = re.compile(r"([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(")


@dataclass
class _OperationSite:
    statement: SQLStatement
    line: int
    evidence: List[str]
    resources: List[str]


def discover_crbp_rbp(java_facts: JavaFacts, sql_statements: Sequence[SQLStatement]) -> Dict[str, object]:
    crbps: List[CRBPItem] = []
    for principal_attr, desc in sorted(java_facts.descriptions.items()):
        tokens = sorted(set(desc.variables) | set(desc.params) | set(desc.returns)) or [principal_attr]
        for token in tokens:
            crbps.append(
                CRBPItem(
                    entity_id=principal_attr,
                    principal_attr=principal_attr,
                    code_var_param=token,
                    evidence=list(desc.evidence),
                )
            )

    guard_map: Dict[str, List[Evidence]] = defaultdict(list)
    for guard in java_facts.guards:
        guard_map[guard.principal_attr].append(guard.to_evidence())

    rbp_map: Dict[Tuple[str, str, str], RBPItem] = {}
    for statement in sql_statements:
        for condition in statement.conditions:
            principal_attrs = _resolve_principal_attrs(condition.param_path or condition.param, java_facts)
            for principal_attr in principal_attrs:
                key = (condition.table, condition.column, principal_attr)
                rbp = rbp_map.get(key)
                if rbp is None:
                    rbp = RBPItem(
                        entity_id=_entity_id(condition.table, condition.column, principal_attr),
                        principal_attr=principal_attr,
                        resource=condition.table,
                        resource_attr=condition.column,
                        code_var_param=condition.param_path or condition.param,
                        relation_type="owner",
                        evidence=[],
                    )
                    rbp_map[key] = rbp
                rbp.evidence.append(Evidence(file=condition.file, line=condition.line, kind="sql", detail=condition.raw))
                rbp.evidence.extend(ev for ev in guard_map.get(principal_attr, []) if ev not in rbp.evidence)

    result = {
        "crbps": [item.to_dict() for item in crbps],
        "crbp_descriptions": {name: desc.to_dict() for name, desc in sorted(java_facts.descriptions.items())},
        "rbps": [item.to_dict() for item in sorted(rbp_map.values(), key=lambda item: (item.resource, item.resource_attr, item.principal_attr))],
        "evidence": {
            "guards": {
                principal_attr: [evidence.to_dict() for evidence in evidences]
                for principal_attr, evidences in sorted(guard_map.items())
            },
            "sql_statements": [statement.to_dict() for statement in sql_statements],
            "param_to_property": {
                key: sorted(value)
                for key, value in sorted(java_facts.param_to_property.items())
            },
        },
        "param_to_property": {key: sorted(value) for key, value in sorted(java_facts.param_to_property.items())},
        "_crbp_items": crbps,
        "_rbp_items": sorted(rbp_map.values(), key=lambda item: (item.resource, item.resource_attr, item.principal_attr)),
    }
    return result


def detect_mrbpc(
    java_facts: JavaFacts,
    sql_statements: Sequence[SQLStatement],
    rbps: Sequence[RBPItem],
    erg: ERGGraph,
    param_to_property: Dict[str, Set[str]],
    reviewer: ReviewerClient,
    focus_endpoint: Optional[str] = None,
) -> Dict[str, object]:
    rebac_pairs = list(erg.rebac_pairs)
    results: List[MRBPCEndpointResult] = []
    findings: List[MRBPCEndpointResult] = []
    all_dataflows: List[MRBPCDataflow] = []

    for endpoint in java_facts.endpoints:
        if focus_endpoint and focus_endpoint not in endpoint.endpoint_id and focus_endpoint not in endpoint.path:
            continue
        matched_statements = _match_statements(endpoint, sql_statements, java_facts)
        operation_sites = _build_operation_sites(endpoint, matched_statements, java_facts)
        resources = sorted({resource for site in operation_sites for resource in site.resources})
        all_groups: List[List[str]] = []
        implemented: Set[str] = set()
        missing: List[str] = []
        dataflows: List[MRBPCDataflow] = []

        for site in operation_sites:
            site_groups = _infer_site_expected_groups(endpoint, site, rebac_pairs, param_to_property)
            all_groups.extend(site_groups)
            site_implemented = _extract_site_implemented_checks(
                endpoint,
                site,
                rebac_pairs,
                java_facts,
                param_to_property,
            )
            implemented.update(site_implemented)
            site_missing = _best_missing(site_groups, site_implemented)
            if site_missing:
                for symbol in site_missing:
                    if symbol not in missing:
                        missing.append(symbol)
                dataflows.extend(_build_site_dataflows(endpoint, site, site_missing, _format_expression(site_groups)))

        groups = _dedupe_groups(all_groups)
        expected_checks = sorted({symbol for group in groups for symbol in group})
        expected_expr = _format_expression(groups)
        result = MRBPCEndpointResult(
            endpoint=endpoint.endpoint_id,
            file=endpoint.file,
            line=endpoint.line,
            http_method=endpoint.http_method,
            path=endpoint.path,
            operation=_operation_from_http(endpoint.http_method),
            resources=resources,
            NeedCheckResources=sorted(resources),
            ExpectedChecks=expected_checks,
            ExpectedExpr=expected_expr,
            ImplementedChecks=sorted(implemented),
            ImplementedResources=_resources_from_checks(sorted(implemented)),
            MissingChecks=sorted(missing),
            MissingResources=_resources_from_checks(sorted(missing)),
            is_mrbpc=bool(missing),
            dataflows=dataflows,
        )
        results.append(result)
        if result.is_mrbpc:
            findings.append(result)
            all_dataflows.extend(result.dataflows)

    review_status = reviewer.review_findings([item.to_dict() for item in findings])
    for result in results:
        result.review_status = review_status
    vulnerable_resource_pairs = sum(len(item.MissingResources) for item in findings)

    return {
        "summary": {
            "endpoints": len(results),
            "vulnerable_endpoints": len(findings),
            "safe_endpoints": len(results) - len(findings),
            "vulnerable_endpoint_resource_pairs": vulnerable_resource_pairs,
            "dataflow_findings": len(all_dataflows),
            "review_status": review_status,
        },
        "endpoints": [item.to_dict() for item in results],
        "findings": [item.to_dict() for item in findings],
        "dataflows": [item.to_dict() for item in all_dataflows],
        "_endpoint_results": results,
    }


def _resolve_principal_attrs(token: str, java_facts: JavaFacts) -> Set[str]:
    props: Set[str] = set()
    leaf = _normalize_identifier(token)
    if not leaf:
        return props
    candidates = set(java_facts.param_to_property.get(leaf, set()))
    if leaf in java_facts.descriptions:
        candidates.add(leaf)
    props = {principal for principal in candidates if _is_semantically_compatible(principal, leaf)}
    if props:
        return props
    if _looks_like_principal(leaf):
        return {leaf}
    return set()


def _entity_id(table: str, column: str, principal_attr: str) -> str:
    if column:
        return _normalize_identifier(column)
    return _normalize_identifier(principal_attr) or _normalize_identifier(table)


def _match_statements(endpoint: Endpoint, sql_statements: Sequence[SQLStatement], java_facts: Optional[JavaFacts] = None) -> List[SQLStatement]:
    body = endpoint.body_text
    matched: List[SQLStatement] = []
    seen_keys: Set[str] = set()
    for statement in sql_statements:
        if statement.statement_id and re.search(r"\.\s*{}\s*\(".format(re.escape(statement.statement_id)), body):
            matched.append(statement)
            seen_keys.add(statement.key())
            continue
        if statement.statement_id and re.search(r"\b{}\b".format(re.escape(statement.statement_id)), body):
            matched.append(statement)
            seen_keys.add(statement.key())
    if java_facts is not None:
        delegated_keys = set(_collect_delegated_mapper_callsites(endpoint, java_facts).keys())
        for statement in sql_statements:
            key = statement.key()
            if key in delegated_keys and key not in seen_keys:
                matched.append(statement)
                seen_keys.add(key)
    return matched


def _infer_site_expected_groups(
    endpoint: Endpoint,
    site: _OperationSite,
    rebac_pairs: Sequence[ReBACPair],
    param_to_property: Dict[str, Set[str]],
) -> List[List[str]]:
    groups: List[List[str]] = []
    site_pairs = _site_pairs(site.resources, rebac_pairs)
    union_groups = _union_groups([site.statement], site_pairs, param_to_property)
    if union_groups:
        groups.extend(union_groups)
    else:
        base_group = sorted({pair.check_id for pair in site_pairs})
        if base_group:
            groups.append(base_group)
    alt_guards = _expected_guard_symbols(endpoint)
    for guard_symbol in alt_guards:
        groups.append([guard_symbol])
    return groups


def _extract_site_implemented_checks(
    endpoint: Endpoint,
    site: _OperationSite,
    rebac_pairs: Sequence[ReBACPair],
    java_facts: JavaFacts,
    param_to_property: Dict[str, Set[str]],
) -> Set[str]:
    implemented: Set[str] = set()
    annotation_blob = "\n".join(endpoint.annotations).lower()
    site_pairs = _site_pairs(site.resources, rebac_pairs)

    for condition in site.statement.conditions:
        if not _is_authorization_condition(site.statement, condition):
            continue
        props = _props_for_token(condition.param_path or condition.param, param_to_property, java_facts)
        for pair in site_pairs:
            if pair.principal_attr in props and pair.rbp_resource == condition.table:
                implemented.add(pair.check_id)

    for guard in java_facts.guards:
        if guard.file != endpoint.file:
            continue
        if guard.line < endpoint.line or guard.line > site.line:
            continue
        for pair in site_pairs:
            if pair.principal_attr == guard.principal_attr:
                implemented.add(pair.check_id)

    for pair in site_pairs:
        if pair.principal_attr.lower() not in annotation_blob:
            continue
        implemented.add(pair.check_id)

    if ADMIN_GUARD_RE.search(annotation_blob):
        implemented.add("guard:adminOverride")
    return implemented


def _union_groups(
    matched_statements: Sequence[SQLStatement],
    rebac_pairs: Sequence[ReBACPair],
    param_to_property: Dict[str, Set[str]],
) -> List[List[str]]:
    groups: List[List[str]] = []
    for statement in matched_statements:
        sql_text = statement.expanded_sql or ""
        if " union " not in sql_text.lower():
            continue
        chunks = re.split(r"\bunion(?:\s+all)?\b", sql_text, flags=re.I)
        for chunk in chunks:
            props = set()
            for token in PLACEHOLDER_RE.findall(chunk):
                props.update(_props_for_token(token, param_to_property, None))
            symbols = sorted({pair.check_id for pair in rebac_pairs if pair.principal_attr in props})
            if symbols:
                groups.append(symbols)
    return groups


def _expected_guard_symbols(endpoint: Endpoint) -> List[str]:
    blob = "\n".join(endpoint.annotations) + "\n" + endpoint.body_text
    if ADMIN_GUARD_RE.search(blob):
        return ["guard:adminOverride"]
    return []


def _props_for_token(token: str, param_to_property: Dict[str, Set[str]], java_facts: Optional[JavaFacts]) -> Set[str]:
    props: Set[str] = set()
    leaf = _normalize_identifier(token)
    if not leaf:
        return props
    props.update(param_to_property.get(leaf, set()))
    if java_facts and leaf in java_facts.descriptions:
        props.add(leaf)
    if not props and _looks_like_principal(leaf):
        props.add(leaf)
    return props


def _site_pairs(resources: Sequence[str], rebac_pairs: Sequence[ReBACPair]) -> List[ReBACPair]:
    resource_set = set(resources)
    pairs = [pair for pair in rebac_pairs if pair.protected_entity in resource_set]
    pairs.sort(key=lambda item: (item.protected_entity, item.principal_attr, item.rbp_resource, item.rbp_resource_attr))
    return pairs


def _best_missing(groups: Sequence[Sequence[str]], implemented: Set[str]) -> List[str]:
    if not groups:
        return []
    best: Optional[List[str]] = None
    for group in groups:
        missing = sorted(symbol for symbol in group if symbol not in implemented)
        if not missing:
            return []
        if best is None or len(missing) < len(best):
            best = missing
    return best or []


def _format_expression(groups: Sequence[Sequence[str]]) -> str:
    rendered: List[str] = []
    for group in groups:
        if not group:
            continue
        if len(group) == 1:
            rendered.append(group[0])
        else:
            rendered.append("(" + " AND ".join(group) + ")")
    return " OR ".join(rendered)


def _build_dataflows(
    endpoint: Endpoint,
    resources: Sequence[str],
    missing_checks: Sequence[str],
    expected_expr: str,
    matched_statements: Sequence[SQLStatement],
) -> List[MRBPCDataflow]:
    evidence = sorted({f"{statement.file}:{statement.start_line}" for statement in matched_statements})
    target_resource = resources[0] if resources else ""
    dataflows: List[MRBPCDataflow] = []
    for missing in missing_checks:
        dataflows.append(
            MRBPCDataflow(
                endpoint=endpoint.endpoint_id,
                resource=target_resource,
                missing_check=missing,
                expected_expr=expected_expr,
                missing_location={"file": endpoint.file, "line": endpoint.line},
                reason="Expected authorization alternative is not satisfied by implemented guards or SQL predicates.",
                evidence=evidence,
            )
        )
    return dataflows


def _build_operation_sites(
    endpoint: Endpoint,
    matched_statements: Sequence[SQLStatement],
    java_facts: JavaFacts,
) -> List[_OperationSite]:
    sites: List[_OperationSite] = []
    seen: Set[Tuple[str, int]] = set()
    endpoint_end = _endpoint_end_line(endpoint)
    delegated_callsites = _collect_delegated_mapper_callsites(endpoint, java_facts)
    for statement in matched_statements:
        mapper_key = statement.key()
        matched_calls = [
            callsite
            for callsite in java_facts.mapper_callsites.get(mapper_key, [])
            if callsite.file == endpoint.file and endpoint.line <= callsite.line <= endpoint_end
        ]
        for callsite in delegated_callsites.get(mapper_key, []):
            if callsite not in matched_calls:
                matched_calls.append(callsite)
        if matched_calls:
            for callsite in matched_calls:
                key = (mapper_key, callsite.line)
                if key in seen:
                    continue
                seen.add(key)
                sites.append(
                    _OperationSite(
                        statement=statement,
                        line=callsite.line,
                        evidence=[f"{callsite.file}:{callsite.line}", f"{statement.file}:{statement.start_line}"],
                        resources=sorted(statement.tables),
                    )
                )
            continue

        line = _locate_statement_use_line(endpoint, statement)
        key = (mapper_key, line)
        if key in seen:
            continue
        seen.add(key)
        sites.append(
            _OperationSite(
                statement=statement,
                line=line,
                evidence=[f"{endpoint.file}:{line}", f"{statement.file}:{statement.start_line}"],
                resources=sorted(statement.tables),
            )
        )
    return sites


def _collect_delegated_mapper_callsites(endpoint: Endpoint, java_facts: JavaFacts) -> Dict[str, List[MapperCallsite]]:
    invocations = _extract_endpoint_invocations(endpoint)
    if not invocations:
        return {}
    _, field_types, _ = _file_context(endpoint.file)
    related: Dict[str, List[object]] = defaultdict(list)
    for mapper_key, callsites in java_facts.mapper_callsites.items():
        for callsite in callsites:
            class_name, _, line_to_method = _file_context(callsite.file)
            enclosing_method = line_to_method.get(callsite.line, "")
            if not enclosing_method:
                continue
            for receiver, method_name in invocations:
                if enclosing_method != method_name:
                    continue
                receiver_type = field_types.get(receiver, "")
                if receiver_type and class_name and receiver_type != class_name:
                    continue
                related[mapper_key].append(callsite)
                break
    return related


def _extract_endpoint_invocations(endpoint: Endpoint) -> List[Tuple[str, str]]:
    seen: Set[Tuple[str, str]] = set()
    ordered: List[Tuple[str, str]] = []
    for receiver, method_name in DOT_CALL_RE.findall(endpoint.body_text or ""):
        item = (receiver, method_name)
        if item in seen:
            continue
        seen.add(item)
        ordered.append(item)
    return ordered


_FILE_CONTEXT_CACHE: Dict[str, Tuple[str, Dict[str, str], Dict[int, str]]] = {}


def _file_context(file_path: str) -> Tuple[str, Dict[str, str], Dict[int, str]]:
    cached = _FILE_CONTEXT_CACHE.get(file_path)
    if cached is not None:
        return cached
    try:
        text = Path(file_path).read_text(encoding="utf-8")
    except OSError:
        result = ("", {}, {})
        _FILE_CONTEXT_CACHE[file_path] = result
        return result
    class_match = CLASS_RE.search(text)
    class_name = class_match.group(1) if class_match else ""
    field_types = {field_name: type_name for type_name, field_name in FIELD_RE.findall(text)}
    line_to_method = _line_to_method_map(text.splitlines())
    result = (class_name, field_types, line_to_method)
    _FILE_CONTEXT_CACHE[file_path] = result
    return result


def _line_to_method_map(lines: Sequence[str]) -> Dict[int, str]:
    mapping: Dict[int, str] = {}
    active_method = ""
    depth = 0
    for index, line in enumerate(lines, start=1):
        signature = METHOD_SIG_RE.match(line.strip())
        if signature:
            active_method = signature.group(1)
        if active_method:
            mapping[index] = active_method
        depth += line.count("{")
        depth -= line.count("}")
        if active_method and depth <= 0 and "}" in line:
            active_method = ""
    return mapping


def _endpoint_end_line(endpoint: Endpoint) -> int:
    return endpoint.line + max(0, endpoint.body_text.count("\n"))


def _locate_statement_use_line(endpoint: Endpoint, statement: SQLStatement) -> int:
    lines = endpoint.body_text.splitlines()
    if statement.statement_id:
        for index, line in enumerate(lines):
            if statement.statement_id in line:
                return endpoint.line + index
    return endpoint.line


def _build_site_dataflows(
    endpoint: Endpoint,
    site: _OperationSite,
    missing_checks: Sequence[str],
    expected_expr: str,
) -> List[MRBPCDataflow]:
    target_resource = site.resources[0] if site.resources else ""
    dataflows: List[MRBPCDataflow] = []
    for missing in missing_checks:
        dataflows.append(
            MRBPCDataflow(
                endpoint=endpoint.endpoint_id,
                resource=target_resource,
                missing_check=missing,
                expected_expr=expected_expr,
                missing_location={"file": endpoint.file, "line": site.line},
                reason="No guard, annotation, interceptor-equivalent, or SQL authorization predicate was found around the concrete operation site.",
                evidence=sorted(set(site.evidence)),
            )
        )
    return dataflows


def _dedupe_groups(groups: Sequence[Sequence[str]]) -> List[List[str]]:
    seen: Set[Tuple[str, ...]] = set()
    result: List[List[str]] = []
    for group in groups:
        normalized = tuple(sorted(set(group)))
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        result.append(list(normalized))
    return result


def _operation_from_http(http_method: str) -> str:
    return "read" if (http_method or "").upper() == "GET" else "write"


def _resources_from_checks(checks: Sequence[str]) -> List[str]:
    resources: Set[str] = set()
    for check in checks:
        if "@" not in check:
            continue
        resource = check.rsplit("@", 1)[-1].strip()
        if resource:
            resources.add(resource)
    return sorted(resources)


_UPDATE_WHERE_LINE_CACHE: Dict[Tuple[str, int, int], Optional[int]] = {}


def _is_authorization_condition(statement: SQLStatement, condition: SQLCondition) -> bool:
    if statement.kind.lower() != "update":
        return True
    where_line = _update_where_line(statement)
    if where_line is None:
        return False
    return condition.line >= where_line


def _update_where_line(statement: SQLStatement) -> Optional[int]:
    cache_key = (statement.file, statement.start_line, statement.end_line)
    if cache_key in _UPDATE_WHERE_LINE_CACHE:
        return _UPDATE_WHERE_LINE_CACHE[cache_key]
    where_re = re.compile(r"\bwhere\b|<\s*where\b", re.I)
    try:
        lines = Path(statement.file).read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        _UPDATE_WHERE_LINE_CACHE[cache_key] = None
        return None
    start = max(1, statement.start_line)
    end = min(len(lines), statement.end_line)
    for line_no in range(start, end + 1):
        if where_re.search(lines[line_no - 1]):
            _UPDATE_WHERE_LINE_CACHE[cache_key] = line_no
            return line_no
    _UPDATE_WHERE_LINE_CACHE[cache_key] = None
    return None


def _normalize_identifier(text: str) -> str:
    clean = (text or "").strip()
    if ":" in clean:
        clean = clean.rsplit(":", 1)[-1]
    if "." in clean:
        clean = clean.rsplit(".", 1)[-1]
    return "".join(ch for ch in clean if ch.isalnum() or ch == "_")


def _looks_like_principal(token: str) -> bool:
    lowered = token.lower()
    markers = ("tenant", "role", "group", "org", "dept", "user", "member", "owner", "dict")
    return any(marker in lowered for marker in markers)


def _is_semantically_compatible(left: str, right: str) -> bool:
    left_norm = _normalize_identifier(left)
    right_norm = _normalize_identifier(right)
    if not left_norm or not right_norm:
        return False
    left_lower = left_norm.lower()
    right_lower = right_norm.lower()
    if left_lower == right_lower:
        return True
    if left_lower in right_lower or right_lower in left_lower:
        return True
    left_terms = _identifier_terms(left_norm)
    right_terms = _identifier_terms(right_norm)
    return bool(left_terms and right_terms and (left_terms & right_terms))


def _identifier_terms(value: str) -> Set[str]:
    snake_like = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value).lower()
    parts = [part for part in re.split(r"[_\W]+", snake_like) if part]
    stopwords = {"id", "ids", "key", "code", "no", "num", "value", "param", "arg", "dto", "vo", "pojo"}
    return {part for part in parts if part not in stopwords}

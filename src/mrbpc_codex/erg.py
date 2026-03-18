from __future__ import annotations

from collections import defaultdict, deque
from typing import Dict, Iterable, List, Sequence, Set, Tuple

from .models import CEIItem, ERGEdge, ERGGraph, NeedProtectedEntity, RBPItem, ReBACPair, SQLStatement
from .sql_mybatis import infer_join_equalities


def build_erg(
    cei_items: Sequence[CEIItem],
    sql_statements: Sequence[SQLStatement],
    rbps: Sequence[RBPItem],
    param_to_property: Dict[str, Set[str]],
) -> Dict[str, object]:
    nodes: Set[str] = set()
    explicit_edges: Dict[Tuple[str, str], ERGEdge] = {}
    implicit_edges: Dict[Tuple[str, str], ERGEdge] = {}
    evidence_map: Dict[str, List[str]] = {}

    for statement in sql_statements:
        for table in statement.tables:
            nodes.add(f"table:{table}")
        for left_table, right_table in infer_join_equalities(statement):
            _add_edge(
                explicit_edges,
                f"table:{left_table}",
                f"table:{right_table}",
                pattern="join_key_equality",
                coupling="data_coupled",
                evidence=[f"{statement.file}:{statement.start_line}"],
            )
        props_by_table: Dict[str, Set[str]] = defaultdict(set)
        for condition in statement.conditions:
            if condition.table:
                for prop in _resolve_props(condition.param_path or condition.param, param_to_property):
                    props_by_table[condition.table].add(prop)
        if len(statement.tables) >= 2:
            for left, right in _pairs(statement.tables):
                shared = sorted(props_by_table.get(left, set()) & props_by_table.get(right, set()))
                if shared:
                    _add_edge(
                        implicit_edges,
                        f"table:{left}",
                        f"table:{right}",
                        pattern="in_query_association",
                        coupling="control_coupled",
                        evidence=[f"prop:{item}" for item in shared] + [f"{statement.file}:{statement.start_line}"],
                    )

    code_var_tables: Dict[str, Set[str]] = defaultdict(set)
    code_var_evidence: Dict[str, Set[str]] = defaultdict(set)
    prop_tables: Dict[str, Set[str]] = defaultdict(set)
    for item in cei_items:
        table = _table_of(item.table_column)
        if table:
            nodes.add(f"table:{table}")
        code_var = _normalize_identifier(item.code_var_param)
        if table and code_var:
            code_var_tables[code_var].add(table)
            code_var_evidence[code_var].update(item.evidence)
        props = _props_from_cei(item, param_to_property)
        for prop in props:
            if table:
                prop_tables[prop].add(table)

    for code_var, tables in code_var_tables.items():
        if len(tables) < 2:
            continue
        for left, right in _pairs(sorted(tables)):
            _add_edge(
                implicit_edges,
                f"table:{left}",
                f"table:{right}",
                pattern="two_step_association",
                coupling="control_coupled",
                evidence=sorted(code_var_evidence.get(code_var, set()) | {f"code_var:{code_var}"}),
            )

    for rbp in rbps:
        principal_node = f"principal:{rbp.principal_attr}"
        resource_node = f"table:{rbp.resource}"
        nodes.add(principal_node)
        nodes.add(resource_node)
        _add_edge(
            implicit_edges,
            principal_node,
            resource_node,
            pattern="principal_controls",
            coupling="control_coupled",
            evidence=[ev.format() for ev in rbp.evidence] or [rbp.check_id()],
        )
        prop_tables[rbp.principal_attr].add(rbp.resource)

    for principal_attr, tables in prop_tables.items():
        if len(tables) < 2:
            continue
        for left, right in _pairs(sorted(tables)):
            _add_edge(
                implicit_edges,
                f"table:{left}",
                f"table:{right}",
                pattern="in_code_association",
                coupling="control_coupled",
                evidence=[f"prop:{principal_attr}"],
            )

    need_protected_entities, rebac_pairs = _infer_protected_entities_and_pairs(rbps, explicit_edges, implicit_edges)
    graph = ERGGraph(
        V=sorted(nodes),
        E_explicit=_sorted_edges(explicit_edges),
        E_implicit=_sorted_edges(implicit_edges),
        Evidence=evidence_map,
        expected_infer_scope=_build_expected_scope(nodes, explicit_edges, implicit_edges),
        need_protected_entities=need_protected_entities,
        rebac_pairs=rebac_pairs,
    )
    for edge in graph.E_explicit:
        evidence_map[f"explicit:{edge.src}->{edge.dst}"] = edge.evidence
    for edge in graph.E_implicit:
        evidence_map[f"implicit:{edge.src}->{edge.dst}"] = edge.evidence
    return {"erg": graph.to_dict(), "_erg": graph}


def _add_edge(
    edge_map: Dict[Tuple[str, str], ERGEdge],
    left: str,
    right: str,
    pattern: str,
    coupling: str,
    evidence: Sequence[str],
) -> None:
    key = tuple(sorted([left, right]))
    edge = edge_map.get(key)
    if edge is None:
        edge = ERGEdge(src=key[0], dst=key[1], patterns=[], coupling=coupling, evidence=[])
        edge_map[key] = edge
    if pattern not in edge.patterns:
        edge.patterns.append(pattern)
    for item in evidence:
        if item not in edge.evidence:
            edge.evidence.append(item)


def _sorted_edges(edge_map: Dict[Tuple[str, str], ERGEdge]) -> List[ERGEdge]:
    return [edge_map[key] for key in sorted(edge_map.keys())]


def _infer_protected_entities_and_pairs(
    rbps: Sequence[RBPItem],
    explicit_edges: Dict[Tuple[str, str], ERGEdge],
    implicit_edges: Dict[Tuple[str, str], ERGEdge],
) -> Tuple[List[NeedProtectedEntity], List[ReBACPair]]:
    adjacency, edge_lookup = _build_table_adjacency(explicit_edges, implicit_edges)
    protected_map: Dict[str, NeedProtectedEntity] = {}
    pair_map: Dict[Tuple[str, str, str, str], ReBACPair] = {}

    for rbp in rbps:
        source = (rbp.resource or "").strip()
        if not source:
            continue
        for target, (path, path_edges) in _reachable_table_paths(source, adjacency, edge_lookup).items():
            evidence = _pair_evidence(rbp, path, path_edges)
            protected = protected_map.get(target)
            if protected is None:
                protected = NeedProtectedEntity(
                    protected_entity=target,
                    reachable_from=[],
                    principal_attrs=[],
                    evidence=[],
                )
                protected_map[target] = protected
            if source not in protected.reachable_from:
                protected.reachable_from.append(source)
            if rbp.principal_attr not in protected.principal_attrs:
                protected.principal_attrs.append(rbp.principal_attr)
            for item in evidence:
                if item not in protected.evidence:
                    protected.evidence.append(item)

            key = (rbp.entity_id, rbp.principal_attr, rbp.resource, target)
            pair = pair_map.get(key)
            if pair is None:
                pair = ReBACPair(
                    check_id=rbp.check_id(target_resource=target),
                    principal_attr=rbp.principal_attr,
                    protected_entity=target,
                    rbp_entity_id=rbp.entity_id,
                    rbp_resource=rbp.resource,
                    rbp_resource_attr=rbp.resource_attr,
                    relation_type=rbp.relation_type,
                    code_var_param=rbp.code_var_param,
                    path=path,
                    patterns=_pair_patterns(path_edges),
                    evidence=[],
                )
                pair_map[key] = pair
            for item in evidence:
                if item not in pair.evidence:
                    pair.evidence.append(item)

    need_protected_entities = sorted(protected_map.values(), key=lambda item: item.protected_entity)
    for item in need_protected_entities:
        item.reachable_from.sort()
        item.principal_attrs.sort()
        item.evidence.sort()
    rebac_pairs = sorted(pair_map.values(), key=lambda item: (item.protected_entity, item.principal_attr, item.rbp_resource, item.rbp_resource_attr))
    return need_protected_entities, rebac_pairs


def _build_table_adjacency(
    explicit_edges: Dict[Tuple[str, str], ERGEdge],
    implicit_edges: Dict[Tuple[str, str], ERGEdge],
) -> Tuple[Dict[str, Set[str]], Dict[Tuple[str, str], ERGEdge]]:
    adjacency: Dict[str, Set[str]] = defaultdict(set)
    edge_lookup: Dict[Tuple[str, str], ERGEdge] = {}
    for edge in list(explicit_edges.values()) + list(implicit_edges.values()):
        left = _table_node_to_name(edge.src)
        right = _table_node_to_name(edge.dst)
        if not left or not right:
            continue
        adjacency[left].add(right)
        adjacency[right].add(left)
        key = tuple(sorted([left, right]))
        merged = edge_lookup.get(key)
        if merged is None:
            merged = ERGEdge(src=key[0], dst=key[1], patterns=[], coupling=edge.coupling, evidence=[])
            edge_lookup[key] = merged
        for pattern in edge.patterns:
            if pattern not in merged.patterns:
                merged.patterns.append(pattern)
        for item in edge.evidence:
            if item not in merged.evidence:
                merged.evidence.append(item)
    return adjacency, edge_lookup


def _reachable_table_paths(
    source: str,
    adjacency: Dict[str, Set[str]],
    edge_lookup: Dict[Tuple[str, str], ERGEdge],
) -> Dict[str, Tuple[List[str], List[ERGEdge]]]:
    paths: Dict[str, Tuple[List[str], List[ERGEdge]]] = {source: ([source], [])}
    queue = deque([source])
    while queue:
        current = queue.popleft()
        current_path, current_edges = paths[current]
        for neighbor in sorted(adjacency.get(current, set())):
            if neighbor in paths:
                continue
            key = tuple(sorted([current, neighbor]))
            edge = edge_lookup.get(key)
            if edge is None:
                continue
            paths[neighbor] = (current_path + [neighbor], current_edges + [edge])
            queue.append(neighbor)
    return paths


def _pair_patterns(path_edges: Sequence[ERGEdge]) -> List[str]:
    if not path_edges:
        return ["direct_rbp_resource"]
    patterns: List[str] = []
    for edge in path_edges:
        for pattern in edge.patterns:
            if pattern not in patterns:
                patterns.append(pattern)
    return patterns


def _pair_evidence(rbp: RBPItem, path: Sequence[str], path_edges: Sequence[ERGEdge]) -> List[str]:
    evidence = [ev.format() for ev in rbp.evidence] or [rbp.check_id()]
    if not path_edges:
        if rbp.resource:
            evidence.append(f"path:{rbp.resource}")
        return sorted(set(evidence))
    for edge in path_edges:
        evidence.extend(edge.evidence)
    evidence.append("path:" + "->".join(path))
    return sorted(set(evidence))


def _build_expected_scope(
    nodes: Iterable[str],
    explicit_edges: Dict[Tuple[str, str], ERGEdge],
    implicit_edges: Dict[Tuple[str, str], ERGEdge],
) -> Dict[str, List[str]]:
    adjacency: Dict[str, Set[str]] = defaultdict(set)
    for edge in list(explicit_edges.values()) + list(implicit_edges.values()):
        adjacency[edge.src].add(edge.dst)
        adjacency[edge.dst].add(edge.src)
    seed_nodes = sorted(node for node in nodes if node.startswith("principal:"))
    queue = deque(seed_nodes)
    visited = set(seed_nodes)
    while queue:
        node = queue.popleft()
        for neighbor in adjacency.get(node, set()):
            if neighbor in visited:
                continue
            visited.add(neighbor)
            queue.append(neighbor)
    scope_nodes = sorted(node for node in visited if node.startswith("table:"))
    return {
        "seed_nodes": seed_nodes,
        "reachable_nodes": sorted(visited),
        "scope_nodes": scope_nodes,
    }


def _resolve_props(token: str, param_to_property: Dict[str, Set[str]]) -> Set[str]:
    props: Set[str] = set()
    leaf = _normalize_identifier(token)
    if not leaf:
        return props
    if leaf in param_to_property:
        props.update(param_to_property[leaf])
    props.add(leaf)
    return props


def _props_from_cei(item: CEIItem, param_to_property: Dict[str, Set[str]]) -> Set[str]:
    props: Set[str] = set()
    code_var = _normalize_identifier(item.code_var_param)
    if code_var:
        props.update(param_to_property.get(code_var, set()))
        props.add(code_var)
    entity = _normalize_identifier(item.entity_id)
    if entity:
        props.update(param_to_property.get(entity, set()))
    return props


def _table_of(table_column: str) -> str:
    clean = (table_column or "").strip()
    if "." not in clean:
        return ""
    return clean.rsplit(".", 1)[0]


def _table_node_to_name(node: str) -> str:
    if not node.startswith("table:"):
        return ""
    return node.split(":", 1)[1]


def _normalize_identifier(text: str) -> str:
    text = (text or "").strip()
    if ":" in text:
        text = text.rsplit(":", 1)[-1]
    if "." in text:
        text = text.rsplit(".", 1)[-1]
    return "".join(ch for ch in text if ch.isalnum() or ch == "_")


def _pairs(items: Sequence[str]) -> Iterable[Tuple[str, str]]:
    for index in range(len(items)):
        for other in range(index + 1, len(items)):
            yield items[index], items[other]

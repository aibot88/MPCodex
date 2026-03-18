from __future__ import annotations

from collections import defaultdict
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .models import CEIItem, JavaFacts, SQLStatement
from .reviewer import ReviewerClient


class _UnionFind:
    def __init__(self) -> None:
        self.parent: Dict[str, str] = {}

    def add(self, node_id: str) -> None:
        if node_id not in self.parent:
            self.parent[node_id] = node_id

    def find(self, node_id: str) -> str:
        if node_id not in self.parent:
            self.parent[node_id] = node_id
            return node_id
        if self.parent[node_id] != node_id:
            self.parent[node_id] = self.find(self.parent[node_id])
        return self.parent[node_id]

    def union(self, left: str, right: str) -> None:
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root != right_root:
            self.parent[right_root] = left_root

    def groups(self) -> Dict[str, List[str]]:
        result: Dict[str, List[str]] = defaultdict(list)
        for node_id in self.parent.keys():
            result[self.find(node_id)].append(node_id)
        return dict(result)


class _Node:
    def __init__(self, kind: str, value: str, side: str) -> None:
        self.kind = kind
        self.value = value
        self.side = side
        self.evidence: Set[str] = set()
        self.sql_anchor = side == "sql"
        self.code_anchor = side == "code"


NODE_KINDS_SQL = {"table_column", "sql_param", "object_field"}
NODE_KINDS_CODE = {"code_var", "mapper_param", "crbp"}


def build_cei(
    java_facts: JavaFacts,
    sql_statements: Sequence[SQLStatement],
    reviewer: ReviewerClient,
) -> Dict[str, object]:
    uf = _UnionFind()
    nodes: Dict[str, _Node] = {}

    def ensure(node_id: str, kind: str, value: str, side: str) -> None:
        uf.add(node_id)
        if node_id not in nodes:
            nodes[node_id] = _Node(kind=kind, value=value, side=side)

    def link(left: Tuple[str, str, str, str], right: Tuple[str, str, str, str], evidence: str) -> None:
        left_id, left_kind, left_value, left_side = left
        right_id, right_kind, right_value, right_side = right
        ensure(left_id, left_kind, left_value, left_side)
        ensure(right_id, right_kind, right_value, right_side)
        uf.union(left_id, right_id)
        if evidence:
            nodes[left_id].evidence.add(evidence)
            nodes[right_id].evidence.add(evidence)
        if left_kind in NODE_KINDS_SQL:
            nodes[left_id].sql_anchor = True
        if right_kind in NODE_KINDS_SQL:
            nodes[right_id].sql_anchor = True
        if left_kind in NODE_KINDS_CODE:
            nodes[left_id].code_anchor = True
        if right_kind in NODE_KINDS_CODE:
            nodes[right_id].code_anchor = True

    for principal_attr, desc in java_facts.descriptions.items():
        crbp_node = (f"crbp:{principal_attr}", "crbp", principal_attr, "code")
        ensure(*crbp_node)
        for evidence in desc.evidence:
            nodes[crbp_node[0]].evidence.add(evidence.format())
        for token in set(desc.variables) | set(desc.params) | set(desc.returns):
            link(crbp_node, (f"code_var:{token}", "code_var", token, "code"), "description")

    for param_name, principal_attrs in java_facts.param_to_property.items():
        leaf = _normalize_identifier(param_name)
        if not leaf:
            continue
        for principal_attr in principal_attrs:
            link(
                (f"sql_param:{leaf}", "sql_param", leaf, "sql"),
                (f"crbp:{principal_attr}", "crbp", principal_attr, "code"),
                "param_to_property",
            )

    for statement in sql_statements:
        mapper_key = statement.key()
        mapper = java_facts.mapper_methods.get(mapper_key)
        callsites = java_facts.mapper_callsites.get(mapper_key, [])
        for condition in statement.conditions:
            table_column = _format_table_column(condition.table, condition.column)
            table_node = (f"table_column:{table_column}", "table_column", table_column, "sql")
            sql_param = _normalize_identifier(condition.param_path or condition.param)
            sql_evidence = f"{condition.file}:{condition.line}"
            if sql_param:
                param_node = (f"sql_param:{sql_param}", "sql_param", sql_param, "sql")
                link(table_node, param_node, sql_evidence)
            else:
                ensure(*table_node)
                nodes[table_node[0]].evidence.add(sql_evidence)
            object_field = statement.column_property_map.get(condition.column) or statement.column_property_map.get(_normalize_identifier(condition.column))
            if object_field:
                link(table_node, (f"object_field:{object_field}", "object_field", object_field, "sql"), sql_evidence)
            if mapper and sql_param:
                param_matches = [param for param in mapper.params if sql_param in ({_normalize_identifier(param.name)} | {_normalize_identifier(alias) for alias in param.aliases})]
                for param in param_matches:
                    mapper_param_value = f"{mapper.namespace}#{mapper.name}:{param.name}"
                    mapper_node = (f"mapper_param:{mapper_param_value}", "mapper_param", mapper_param_value, "code")
                    link((f"sql_param:{sql_param}", "sql_param", sql_param, "sql"), mapper_node, sql_evidence)
                    for callsite in callsites:
                        if param.index < len(callsite.args):
                            arg = callsite.args[param.index].strip()
                            if arg:
                                link(mapper_node, (f"code_var:{arg}", "code_var", arg, "code"), f"{callsite.file}:{callsite.line}")

        for column, object_field in statement.column_property_map.items():
            if not statement.tables:
                continue
            table_column = _format_table_column(statement.tables[0], column)
            link(
                (f"table_column:{table_column}", "table_column", table_column, "sql"),
                (f"object_field:{object_field}", "object_field", object_field, "sql"),
                f"{statement.file}:{statement.start_line}",
            )

    groups = uf.groups()
    candidates = _build_reviewer_candidates(groups, nodes)
    accepted_links, review_status = reviewer.review_cei_candidates(candidates)
    for accepted in accepted_links:
        left = accepted.get("from", "")
        right = accepted.get("to", "")
        if left in nodes and right in nodes:
            uf.union(left, right)
            evidence = accepted.get("evidence", "reviewer")
            nodes[left].evidence.add(str(evidence))
            nodes[right].evidence.add(str(evidence))

    final_groups = uf.groups()
    cei_items = _build_cei_items(final_groups, nodes)
    meta = {
        "total_items": len(cei_items),
        "rule_aligned": len(_rule_aligned_groups(final_groups, nodes)),
        "llm_completed": len(accepted_links),
        "llm_failed_or_skipped": len(candidates) - len(accepted_links),
        "review_status": review_status,
    }
    return {
        "cei": [item.to_dict() for item in cei_items],
        "cei_meta": meta,
        "llm_completed_links": accepted_links,
        "_cei_items": cei_items,
    }


def _build_cei_items(groups: Dict[str, List[str]], nodes: Dict[str, _Node]) -> List[CEIItem]:
    result: List[CEIItem] = []
    for component in groups.values():
        table_columns = sorted(nodes[node_id].value for node_id in component if nodes[node_id].kind == "table_column")
        object_fields = sorted(nodes[node_id].value for node_id in component if nodes[node_id].kind == "object_field")
        code_vars = sorted(nodes[node_id].value for node_id in component if nodes[node_id].kind in {"code_var", "mapper_param", "crbp"})
        evidence = sorted({ev for node_id in component for ev in nodes[node_id].evidence})
        if not table_columns and not object_fields and not code_vars:
            continue
        entity_id = _choose_entity_id(table_columns, object_fields, code_vars)
        table_targets = table_columns or [""]
        for table_column in table_targets:
            result.append(
                CEIItem(
                    entity_id=entity_id,
                    table_column=table_column,
                    object_field=object_fields[0] if object_fields else "",
                    code_var_param=code_vars[0] if code_vars else "",
                    evidence=evidence,
                )
            )
    return result


def _rule_aligned_groups(groups: Dict[str, List[str]], nodes: Dict[str, _Node]) -> List[List[str]]:
    aligned: List[List[str]] = []
    for component in groups.values():
        has_sql = any(nodes[node_id].sql_anchor for node_id in component)
        has_code = any(nodes[node_id].code_anchor for node_id in component)
        if has_sql and has_code:
            aligned.append(component)
    return aligned


def _build_reviewer_candidates(groups: Dict[str, List[str]], nodes: Dict[str, _Node]) -> List[Dict[str, object]]:
    sql_nodes: Dict[str, List[str]] = defaultdict(list)
    code_nodes: Dict[str, List[str]] = defaultdict(list)
    for component in groups.values():
        has_sql = any(nodes[node_id].sql_anchor for node_id in component)
        has_code = any(nodes[node_id].code_anchor for node_id in component)
        if has_sql and has_code:
            continue
        for node_id in component:
            norm = _normalize_identifier(nodes[node_id].value)
            if not norm:
                continue
            if nodes[node_id].sql_anchor:
                sql_nodes[norm].append(node_id)
            if nodes[node_id].code_anchor:
                code_nodes[norm].append(node_id)
    candidates: List[Dict[str, object]] = []
    for norm, sql_ids in sql_nodes.items():
        for sql_id in sql_ids:
            for code_id in code_nodes.get(norm, []):
                candidates.append(
                    {
                        "from": sql_id,
                        "to": code_id,
                        "anchors": sorted(nodes[sql_id].evidence | nodes[code_id].evidence),
                    }
                )
    return candidates


def _choose_entity_id(table_columns: Sequence[str], object_fields: Sequence[str], code_vars: Sequence[str]) -> str:
    if table_columns:
        return _leaf(table_columns[0])
    if object_fields:
        return _leaf(object_fields[0])
    if code_vars:
        return _leaf(code_vars[0])
    return "entity"


def _format_table_column(table: str, column: str) -> str:
    clean_table = (table or "").strip()
    clean_column = (column or "").strip()
    return f"{clean_table}.{clean_column}" if clean_table else clean_column


def _leaf(text: str) -> str:
    clean = (text or "").strip()
    if ":" in clean:
        clean = clean.rsplit(":", 1)[-1]
    if "." in clean:
        clean = clean.rsplit(".", 1)[-1]
    if "#" in clean:
        clean = clean.rsplit("#", 1)[-1]
    return clean


def _normalize_identifier(text: str) -> str:
    return "".join(ch for ch in _leaf(text) if ch.isalnum() or ch == "_")

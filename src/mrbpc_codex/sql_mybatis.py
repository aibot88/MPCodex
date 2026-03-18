from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .models import SQLCondition, SQLStatement


STATEMENT_START_RE = re.compile(r"<\s*(select|update|delete|insert|sql)\b([^>]*)>", re.I)
STATEMENT_END_RE = re.compile(r"</\s*(select|update|delete|insert|sql)\s*>", re.I)
ATTR_RE = re.compile(r'(\w+)\s*=\s*"([^"]*)"')
MAPPER_NS_RE = re.compile(r"<\s*mapper\b[^>]*\bnamespace\s*=\s*\"([^\"]+)\"", re.I)
INCLUDE_RE = re.compile(r"<\s*include\b[^>]*\brefid\s*=\s*\"([^\"]+)\"[^>]*/?\s*>", re.I)
SQL_FRAGMENT_RE = re.compile(r"<\s*sql\b([^>]*)>([\s\S]*?)</\s*sql\s*>", re.I)
RESULT_MAP_RE = re.compile(r"<\s*resultMap\b([^>]*)>([\s\S]*?)</\s*resultMap\s*>", re.I)
RESULT_ITEM_RE = re.compile(
    r"<\s*(?:id|result)\b[^>]*\bcolumn\s*=\s*\"([^\"]+)\"[^>]*\bproperty\s*=\s*\"([^\"]+)\"[^>]*/?\s*>",
    re.I,
)
FROM_RE = re.compile(r"\bfrom\s+([\w\.]+)(?:\s+(\w+))?", re.I)
JOIN_RE = re.compile(r"\bjoin\s+([\w\.]+)(?:\s+(\w+))?", re.I)
UPDATE_RE = re.compile(r"\bupdate\s+([\w\.]+)(?:\s+(\w+))?", re.I)
DELETE_RE = re.compile(r"\bdelete\s+from\s+([\w\.]+)(?:\s+(\w+))?", re.I)
INSERT_RE = re.compile(r"\binsert\s+into\s+([\w\.]+)(?:\s*\()", re.I)
SELECT_RE = re.compile(r"\bselect\s+(.*?)\s+from\b", re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")
COND_RE = re.compile(
    r"([`\w\.]+)\s*(=|in|like|>=|<=|<>|<|>)\s*(#\{([\w\.]+)(?:,[^}]*)?\}|\$\{([\w\.]+)\}|@\{([^}]+)\})",
    re.I,
)
COLUMN_EQ_RE = re.compile(r"([`\w\.]+)\s*=\s*([`\w\.]+)")


class StatementAccumulator:
    def __init__(
        self,
        file_path: str,
        namespace: str,
        kind: str,
        attrs: Dict[str, str],
        start_line: int,
        result_maps: Dict[str, Dict[str, str]],
    ) -> None:
        self.file_path = file_path
        self.namespace = namespace
        self.kind = kind.lower()
        self.attrs = attrs
        self.start_line = start_line
        self.result_maps = result_maps
        self.lines: List[Tuple[int, str]] = []

    def add_line(self, line_number: int, line: str) -> None:
        self.lines.append((line_number, line))

    def build(self, sql_fragments: Dict[str, List[str]]) -> SQLStatement:
        expanded_lines = _expand_lines(self.lines, sql_fragments)
        expanded_sql = "\n".join(line for _, line in expanded_lines)
        plain_sql = TAG_RE.sub(" ", expanded_sql)
        alias_map, tables = _extract_tables(plain_sql)
        conditions = _extract_conditions(self.file_path, expanded_lines, alias_map, tables)
        result_map_id = self.attrs.get("resultMap", "")
        return SQLStatement(
            file=self.file_path,
            start_line=self.start_line,
            end_line=self.lines[-1][0] if self.lines else self.start_line,
            kind=self.kind,
            tables=tables,
            alias_map=alias_map,
            select_cols=_extract_select_columns(plain_sql),
            conditions=conditions,
            namespace=self.namespace,
            statement_id=self.attrs.get("id", ""),
            parameter_type=self.attrs.get("parameterType", ""),
            result_map=result_map_id,
            result_type=self.attrs.get("resultType", ""),
            column_property_map=self.result_maps.get(result_map_id, {}),
            expanded_sql=expanded_sql,
        )


def parse_mybatis_xml(path: str) -> List[SQLStatement]:
    text = _read(path)
    if not text:
        return []
    lines = text.splitlines()
    namespace = _extract_namespace(text)
    fragments = _extract_sql_fragments(text)
    result_maps = _extract_result_maps(text)
    statements: List[SQLStatement] = []
    current: Optional[StatementAccumulator] = None

    for line_number, line in enumerate(lines, start=1):
        if current is None:
            match = STATEMENT_START_RE.search(line)
            if not match:
                continue
            kind = match.group(1).lower()
            attrs = _parse_attrs(match.group(2) or "")
            current = StatementAccumulator(path, namespace, kind, attrs, line_number, result_maps)
            current.add_line(line_number, line)
            if STATEMENT_END_RE.search(line):
                statements.append(current.build(fragments))
                current = None
            continue

        current.add_line(line_number, line)
        if STATEMENT_END_RE.search(line):
            statements.append(current.build(fragments))
            current = None
    return statements


def parse_sql_files(scan_xml_files: Sequence[str]) -> List[SQLStatement]:
    statements: List[SQLStatement] = []
    for path in scan_xml_files:
        statements.extend(parse_mybatis_xml(path))
    return statements


def infer_join_equalities(statement: SQLStatement) -> List[Tuple[str, str]]:
    matches: List[Tuple[str, str]] = []
    for left, right in COLUMN_EQ_RE.findall(statement.expanded_sql or ""):
        if "#{" in left or "#{" in right:
            continue
        left_table = _table_from_qualified(left, statement.alias_map)
        right_table = _table_from_qualified(right, statement.alias_map)
        if left_table and right_table and left_table != right_table:
            matches.append((left_table, right_table))
    return matches


def _read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _parse_attrs(raw: str) -> Dict[str, str]:
    attrs: Dict[str, str] = {}
    for key, value in ATTR_RE.findall(raw):
        attrs[key] = value
    return attrs


def _extract_namespace(text: str) -> str:
    match = MAPPER_NS_RE.search(text)
    return (match.group(1) if match else "").strip()


def _normalize_refid(refid: str) -> str:
    refid = (refid or "").strip()
    if "." in refid:
        return refid.split(".")[-1]
    return refid


def _extract_sql_fragments(text: str) -> Dict[str, List[str]]:
    raw: Dict[str, List[str]] = {}
    for attrs_blob, body in SQL_FRAGMENT_RE.findall(text):
        attrs = _parse_attrs(attrs_blob)
        fragment_id = attrs.get("id", "").strip()
        if fragment_id:
            raw[fragment_id] = body.splitlines()
    memo: Dict[str, List[str]] = {}
    for fragment_id in list(raw.keys()):
        _expand_fragment(fragment_id, raw, memo, [])
    return memo


def _expand_fragment(
    fragment_id: str,
    raw: Dict[str, List[str]],
    memo: Dict[str, List[str]],
    stack: List[str],
) -> List[str]:
    if fragment_id in memo:
        return memo[fragment_id]
    if fragment_id in stack:
        return raw.get(fragment_id, [])
    stack.append(fragment_id)
    result: List[str] = []
    for line in raw.get(fragment_id, []):
        match = INCLUDE_RE.search(line)
        if not match:
            result.append(line)
            continue
        refid = _normalize_refid(match.group(1))
        expanded = _expand_fragment(refid, raw, memo, stack)
        if line.strip() == match.group(0).strip():
            result.extend(expanded)
        else:
            replaced = INCLUDE_RE.sub(" ".join(item.strip() for item in expanded if item.strip()), line)
            result.append(replaced)
    stack.pop()
    memo[fragment_id] = result
    return result


def _extract_result_maps(text: str) -> Dict[str, Dict[str, str]]:
    result: Dict[str, Dict[str, str]] = {}
    for attrs_blob, body in RESULT_MAP_RE.findall(text):
        attrs = _parse_attrs(attrs_blob)
        map_id = attrs.get("id", "").strip()
        if not map_id:
            continue
        mapping: Dict[str, str] = {}
        for column, prop in RESULT_ITEM_RE.findall(body):
            clean_col = _column_leaf(column)
            mapping[clean_col] = prop.strip()
        result[map_id] = mapping
    return result


def _expand_lines(lines: Sequence[Tuple[int, str]], fragments: Dict[str, List[str]]) -> List[Tuple[int, str]]:
    expanded: List[Tuple[int, str]] = []
    for line_number, line in lines:
        match = INCLUDE_RE.search(line)
        if not match:
            expanded.append((line_number, line))
            continue
        refid = _normalize_refid(match.group(1))
        fragment_lines = fragments.get(refid, [])
        if not fragment_lines:
            expanded.append((line_number, line))
            continue
        if line.strip() == match.group(0).strip():
            for fragment_line in fragment_lines:
                expanded.append((line_number, fragment_line))
        else:
            merged = INCLUDE_RE.sub(" ".join(item.strip() for item in fragment_lines if item.strip()), line)
            expanded.append((line_number, merged))
    return expanded


def _extract_tables(sql: str) -> Tuple[Dict[str, str], List[str]]:
    alias_map: Dict[str, str] = {}
    tables: List[str] = []
    for table, alias in FROM_RE.findall(sql):
        cleaned = _normalize_table(table)
        if cleaned and cleaned not in tables:
            tables.append(cleaned)
        if alias:
            alias_map[alias] = cleaned
    for table, alias in JOIN_RE.findall(sql):
        cleaned = _normalize_table(table)
        if cleaned and cleaned not in tables:
            tables.append(cleaned)
        if alias:
            alias_map[alias] = cleaned
    for table, alias in UPDATE_RE.findall(sql):
        cleaned = _normalize_table(table)
        if cleaned and cleaned not in tables:
            tables.append(cleaned)
        if alias:
            alias_map[alias] = cleaned
    for table, alias in DELETE_RE.findall(sql):
        cleaned = _normalize_table(table)
        if cleaned and cleaned not in tables:
            tables.append(cleaned)
        if alias:
            alias_map[alias] = cleaned
    for table in INSERT_RE.findall(sql):
        cleaned = _normalize_table(table)
        if cleaned and cleaned not in tables:
            tables.append(cleaned)
    return alias_map, tables


def _extract_select_columns(sql: str) -> List[str]:
    match = SELECT_RE.search(sql)
    if not match:
        return []
    columns = []
    for item in match.group(1).split(","):
        clean = item.strip()
        if clean:
            columns.append(clean)
    return columns


def _extract_conditions(
    file_path: str,
    lines: Sequence[Tuple[int, str]],
    alias_map: Dict[str, str],
    tables: Sequence[str],
) -> List[SQLCondition]:
    conditions: List[SQLCondition] = []
    default_table = tables[0] if tables else ""
    for line_number, line in lines:
        for column_expr, operator, placeholder, hash_path, dollar_path, velocity_path in COND_RE.findall(line):
            param_path = hash_path or dollar_path or velocity_path or ""
            param_name = param_path.split(".")[-1] if param_path else ""
            table, column = _split_table_column(column_expr, alias_map, default_table)
            conditions.append(
                SQLCondition(
                    file=file_path,
                    line=line_number,
                    table=table,
                    column=column,
                    param=param_name,
                    raw=line.strip(),
                    param_path=param_path,
                    operator=operator.lower(),
                    placeholder_style=placeholder[:2],
                )
            )
    return conditions


def _split_table_column(expr: str, alias_map: Dict[str, str], default_table: str) -> Tuple[str, str]:
    cleaned = expr.replace("`", "").strip()
    if "." not in cleaned:
        return default_table, cleaned
    left, right = cleaned.rsplit(".", 1)
    return alias_map.get(left, left), right


def _table_from_qualified(expr: str, alias_map: Dict[str, str]) -> str:
    cleaned = expr.replace("`", "").strip()
    if "." not in cleaned:
        return ""
    left = cleaned.rsplit(".", 1)[0]
    return alias_map.get(left, left)


def _normalize_table(table: str) -> str:
    return table.replace("`", "").strip()


def _column_leaf(column: str) -> str:
    clean = column.replace("`", "").strip()
    if "." in clean:
        clean = clean.rsplit(".", 1)[-1]
    return clean

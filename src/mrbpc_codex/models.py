from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Set


@dataclass
class Evidence:
    file: str
    line: int
    kind: str
    detail: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "file": self.file,
            "line": self.line,
            "kind": self.kind,
            "detail": self.detail,
        }

    def format(self) -> str:
        return f"{self.file}:{self.line}"


@dataclass
class SourceScan:
    codebase_path: str
    java_files: List[str] = field(default_factory=list)
    kotlin_files: List[str] = field(default_factory=list)
    xml_files: List[str] = field(default_factory=list)
    sql_files: List[str] = field(default_factory=list)
    file_texts: Dict[str, str] = field(default_factory=dict)


@dataclass
class CRBPDescription:
    principal_attr: str
    variables: Set[str] = field(default_factory=set)
    params: Set[str] = field(default_factory=set)
    returns: Set[str] = field(default_factory=set)
    callsites: List[str] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "principal_attr": self.principal_attr,
            "variables": sorted(self.variables),
            "params": sorted(self.params),
            "returns": sorted(self.returns),
            "callsites": self.callsites,
            "evidence": [ev.to_dict() for ev in self.evidence],
        }


@dataclass
class CRBPItem:
    entity_id: str
    principal_attr: str
    resource: str = ""
    resource_attr: str = ""
    code_var_param: str = ""
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "entity_id": self.entity_id,
            "principal_attr": self.principal_attr,
            "resource": self.resource,
            "resource_attr": self.resource_attr,
            "code.var/param": self.code_var_param,
            "evidence": [ev.to_dict() for ev in self.evidence],
        }


@dataclass
class RBPItem:
    entity_id: str
    principal_attr: str
    resource: str
    resource_attr: str
    code_var_param: str
    relation_type: str = "owner"
    evidence: List[Evidence] = field(default_factory=list)

    def check_id(self, target_resource: Optional[str] = None) -> str:
        resource = target_resource or self.resource
        return "prop:{resource}#{principal}@{target}".format(
            resource=self.resource,
            principal=self.principal_attr,
            target=resource,
        )

    def to_dict(self) -> Dict[str, object]:
        return {
            "entity_id": self.entity_id,
            "principal_attr": self.principal_attr,
            "resource": self.resource,
            "resource_attr": self.resource_attr,
            "code.var/param": self.code_var_param,
            "relation_type": self.relation_type,
            "evidence": [ev.to_dict() for ev in self.evidence],
        }


@dataclass
class MapperParam:
    name: str
    index: int
    aliases: Set[str] = field(default_factory=set)


@dataclass
class MapperMethod:
    namespace: str
    name: str
    file: str
    line: int
    params: List[MapperParam] = field(default_factory=list)


@dataclass
class MapperCallsite:
    file: str
    line: int
    receiver: str
    method_name: str
    args: List[str] = field(default_factory=list)
    receiver_types: Set[str] = field(default_factory=set)


@dataclass
class JavaGuard:
    principal_attr: str
    file: str
    line: int
    expression: str
    guard_type: str = "if"

    def to_evidence(self) -> Evidence:
        return Evidence(file=self.file, line=self.line, kind="code", detail=self.expression)


@dataclass
class Endpoint:
    file: str
    line: int
    class_name: str
    method_name: str
    http_method: str
    path: str
    params: List[str] = field(default_factory=list)
    annotations: List[str] = field(default_factory=list)
    body_text: str = ""

    @property
    def endpoint_id(self) -> str:
        return f"{self.http_method} {self.path} ({self.class_name}#{self.method_name})"


@dataclass
class JavaFacts:
    descriptions: Dict[str, CRBPDescription] = field(default_factory=dict)
    guards: List[JavaGuard] = field(default_factory=list)
    endpoints: List[Endpoint] = field(default_factory=list)
    mapper_methods: Dict[str, MapperMethod] = field(default_factory=dict)
    mapper_callsites: Dict[str, List[MapperCallsite]] = field(default_factory=dict)
    param_to_property: Dict[str, Set[str]] = field(default_factory=dict)


@dataclass
class SQLCondition:
    file: str
    line: int
    table: str
    column: str
    param: str
    raw: str
    param_path: str = ""
    operator: str = ""
    placeholder_style: str = ""

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class SQLStatement:
    file: str
    start_line: int
    end_line: int
    kind: str
    tables: List[str] = field(default_factory=list)
    alias_map: Dict[str, str] = field(default_factory=dict)
    select_cols: List[str] = field(default_factory=list)
    conditions: List[SQLCondition] = field(default_factory=list)
    namespace: str = ""
    statement_id: str = ""
    parameter_type: str = ""
    result_map: str = ""
    result_type: str = ""
    column_property_map: Dict[str, str] = field(default_factory=dict)
    expanded_sql: str = ""

    def key(self) -> str:
        if self.namespace and self.statement_id:
            return f"{self.namespace}#{self.statement_id}"
        return self.statement_id or self.file

    def to_dict(self) -> Dict[str, object]:
        return {
            "file": self.file,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "kind": self.kind,
            "tables": self.tables,
            "alias_map": self.alias_map,
            "select_cols": self.select_cols,
            "conditions": [cond.to_dict() for cond in self.conditions],
            "namespace": self.namespace,
            "statement_id": self.statement_id,
            "parameter_type": self.parameter_type,
            "result_map": self.result_map,
            "result_type": self.result_type,
            "column_property_map": self.column_property_map,
            "expanded_sql": self.expanded_sql,
        }


@dataclass
class CEIItem:
    entity_id: str
    table_column: str
    object_field: str
    code_var_param: str
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "entity_id": self.entity_id,
            "table.column": self.table_column,
            "object.field": self.object_field,
            "code.var/param": self.code_var_param,
            "evidence": self.evidence,
        }


@dataclass
class ERGEdge:
    src: str
    dst: str
    patterns: List[str] = field(default_factory=list)
    coupling: str = ""
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "from": self.src,
            "to": self.dst,
            "patterns": self.patterns,
            "coupling": self.coupling,
            "evidence": self.evidence,
        }


@dataclass
class NeedProtectedEntity:
    protected_entity: str
    reachable_from: List[str] = field(default_factory=list)
    principal_attrs: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "protected_entity": self.protected_entity,
            "reachable_from": self.reachable_from,
            "principal_attrs": self.principal_attrs,
            "evidence": self.evidence,
        }


@dataclass
class ReBACPair:
    check_id: str
    principal_attr: str
    protected_entity: str
    rbp_entity_id: str
    rbp_resource: str
    rbp_resource_attr: str
    relation_type: str = "owner"
    code_var_param: str = ""
    path: List[str] = field(default_factory=list)
    patterns: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "check_id": self.check_id,
            "principal_attr": self.principal_attr,
            "protected_entity": self.protected_entity,
            "rbp_entity_id": self.rbp_entity_id,
            "rbp_resource": self.rbp_resource,
            "rbp_resource_attr": self.rbp_resource_attr,
            "relation_type": self.relation_type,
            "code.var/param": self.code_var_param,
            "path": self.path,
            "patterns": self.patterns,
            "evidence": self.evidence,
        }


@dataclass
class ERGGraph:
    V: List[str] = field(default_factory=list)
    E_explicit: List[ERGEdge] = field(default_factory=list)
    E_implicit: List[ERGEdge] = field(default_factory=list)
    Evidence: Dict[str, List[str]] = field(default_factory=dict)
    expected_infer_scope: Dict[str, List[str]] = field(default_factory=dict)
    need_protected_entities: List[NeedProtectedEntity] = field(default_factory=list)
    rebac_pairs: List[ReBACPair] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "V": self.V,
            "E_explicit": [edge.to_dict() for edge in self.E_explicit],
            "E_implicit": [edge.to_dict() for edge in self.E_implicit],
            "Evidence": self.Evidence,
            "expected_infer_scope": self.expected_infer_scope,
            "need_protected_entities": [item.to_dict() for item in self.need_protected_entities],
            "rebac_pairs": [item.to_dict() for item in self.rebac_pairs],
        }


@dataclass
class MRBPCDataflow:
    endpoint: str
    resource: str
    missing_check: str
    expected_expr: str
    missing_location: Dict[str, object]
    reason: str
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class MRBPCEndpointResult:
    endpoint: str
    file: str
    line: int
    http_method: str
    path: str
    operation: str
    resources: List[str] = field(default_factory=list)
    NeedCheckResources: List[str] = field(default_factory=list)
    ExpectedChecks: List[str] = field(default_factory=list)
    ExpectedExpr: str = ""
    ImplementedChecks: List[str] = field(default_factory=list)
    ImplementedResources: List[str] = field(default_factory=list)
    MissingChecks: List[str] = field(default_factory=list)
    MissingResources: List[str] = field(default_factory=list)
    is_mrbpc: bool = False
    dataflows: List[MRBPCDataflow] = field(default_factory=list)
    review_status: str = "not_requested"

    def to_dict(self) -> Dict[str, object]:
        return {
            "endpoint": self.endpoint,
            "file": self.file,
            "line": self.line,
            "http_method": self.http_method,
            "path": self.path,
            "operation": self.operation,
            "resources": self.resources,
            "NeedCheckResources": self.NeedCheckResources,
            "ExpectedChecks": self.ExpectedChecks,
            "ExpectedExpr": self.ExpectedExpr,
            "ImplementedChecks": self.ImplementedChecks,
            "ImplementedResources": self.ImplementedResources,
            "MissingChecks": self.MissingChecks,
            "MissingResources": self.MissingResources,
            "is_mrbpc": self.is_mrbpc,
            "dataflows": [item.to_dict() for item in self.dataflows],
            "review_status": self.review_status,
        }

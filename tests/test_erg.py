from __future__ import annotations

import unittest

from mrbpc_codex.erg import build_erg
from mrbpc_codex.models import CEIItem, Evidence, RBPItem, SQLCondition, SQLStatement


class ERGTests(unittest.TestCase):
    def test_build_explicit_and_implicit_edges(self) -> None:
        cei_items = [
            CEIItem(entity_id="id", table_column="table_a.id", object_field="", code_var_param="ids", evidence=["/tmp/A.xml:10"]),
            CEIItem(entity_id="a_id", table_column="table_b.a_id", object_field="", code_var_param="ids", evidence=["/tmp/B.xml:20"]),
        ]
        sql_statements = [
            SQLStatement(
                file="/tmp/JoinMapper.xml",
                start_line=1,
                end_line=8,
                kind="select",
                tables=["table_a", "table_b"],
                alias_map={"a": "table_a", "b": "table_b"},
                conditions=[
                    SQLCondition(file="/tmp/JoinMapper.xml", line=5, table="table_a", column="tenant_id", param="tenantId", raw="a.tenant_id = #{tenantId}", param_path="tenantId", operator="=", placeholder_style="#{}"),
                    SQLCondition(file="/tmp/JoinMapper.xml", line=6, table="table_b", column="tenant_id", param="tenantId", raw="b.tenant_id = #{tenantId}", param_path="tenantId", operator="=", placeholder_style="#{}"),
                ],
                namespace="com.demo.JoinMapper",
                statement_id="list",
                expanded_sql="select * from table_a a join table_b b on b.a_id = a.id where a.tenant_id = #{tenantId} and b.tenant_id = #{tenantId}",
            )
        ]
        rbps = [
            RBPItem(entity_id="tenant_id", principal_attr="tenantId", resource="table_a", resource_attr="tenant_id", code_var_param="tenantId", evidence=[Evidence(file="/tmp/JoinMapper.xml", line=5, kind="sql")]),
        ]

        result = build_erg(cei_items, sql_statements, rbps, {"tenantId": {"tenantId"}})["erg"]
        explicit = result["E_explicit"]
        implicit = result["E_implicit"]
        protected_entities = result["need_protected_entities"]
        rebac_pairs = result["rebac_pairs"]

        self.assertTrue(any("join_key_equality" in edge["patterns"] for edge in explicit))
        self.assertTrue(any("in_query_association" in edge["patterns"] for edge in implicit))
        self.assertTrue(any("two_step_association" in edge["patterns"] for edge in implicit))
        self.assertTrue(any("principal_controls" in edge["patterns"] for edge in implicit))
        self.assertTrue(any(item["protected_entity"] == "table_b" for item in protected_entities))
        self.assertTrue(any(item["check_id"] == "prop:table_a#tenantId@table_b" for item in rebac_pairs))


if __name__ == "__main__":
    unittest.main()

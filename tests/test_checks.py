from __future__ import annotations

import tempfile
import textwrap
import unittest
from pathlib import Path

from mrbpc_codex.checks import detect_mrbpc
from mrbpc_codex.erg import build_erg
from mrbpc_codex.java_flow import analyze_java_sources
from mrbpc_codex.models import CEIItem, Evidence, ERGGraph, RBPItem, ReBACPair, SQLCondition, SQLStatement
from mrbpc_codex.reviewer import ReviewerClient
from mrbpc_codex.source_scan import scan_codebase
from mrbpc_codex.sql_mybatis import parse_sql_files


def _pair(rbp: RBPItem, protected_entity: str) -> ReBACPair:
    return ReBACPair(
        check_id=rbp.check_id(target_resource=protected_entity),
        principal_attr=rbp.principal_attr,
        protected_entity=protected_entity,
        rbp_entity_id=rbp.entity_id,
        rbp_resource=rbp.resource,
        rbp_resource_attr=rbp.resource_attr,
        relation_type=rbp.relation_type,
        code_var_param=rbp.code_var_param,
        path=[rbp.resource, protected_entity] if rbp.resource and rbp.resource != protected_entity else [protected_entity],
        patterns=["direct_rbp_resource"] if rbp.resource == protected_entity else ["join_key_equality"],
        evidence=[],
    )


class CheckTests(unittest.TestCase):
    def test_service_delegation_keeps_mapper_update_attached_to_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "RoleController.java").write_text(
                textwrap.dedent(
                    """\
                    package com.demo;
                    import org.springframework.web.bind.annotation.*;
                    @RestController
                    @RequestMapping("/role")
                    public class RoleController {
                        private RoleService roleService;
                        @PutMapping("/update")
                        public String update() {
                            roleService.updateRole();
                            return "ok";
                        }
                    }
                    """
                ),
                encoding="utf-8",
            )
            (root / "RoleService.java").write_text(
                textwrap.dedent(
                    """\
                    package com.demo;
                    public class RoleService {
                        private RoleMapper roleMapper;
                        public int updateRole() {
                            Role role = new Role();
                            role.setId(1L);
                            return roleMapper.updateByPrimaryKeySelective(role);
                        }
                    }
                    class Role {
                        private Long id;
                        private Long tenantId;
                        public void setId(Long id){ this.id = id; }
                        public Long getId(){ return id; }
                        public Long getTenantId(){ return tenantId; }
                    }
                    """
                ),
                encoding="utf-8",
            )
            (root / "RoleMapper.java").write_text(
                textwrap.dedent(
                    """\
                    package com.demo;
                    public interface RoleMapper {
                        int updateByPrimaryKeySelective(Role role);
                    }
                    """
                ),
                encoding="utf-8",
            )
            (root / "RoleMapper.xml").write_text(
                textwrap.dedent(
                    """\
                    <mapper namespace="com.demo.RoleMapper">
                      <update id="updateByPrimaryKeySelective">
                        update jsh_role
                        set tenant_id = #{tenantId},
                            name = 'x'
                        where id = #{id}
                      </update>
                    </mapper>
                    """
                ),
                encoding="utf-8",
            )

            scan = scan_codebase(str(root))
            facts = analyze_java_sources(scan)
            sql_statements = parse_sql_files(scan.xml_files)
            rbps = [
                RBPItem(
                    entity_id="tenant_id",
                    principal_attr="tenantId",
                    resource="jsh_role",
                    resource_attr="tenant_id",
                    code_var_param="tenantId",
                    evidence=[Evidence(file=str(root / "seed.java"), line=1, kind="code")],
                ),
            ]
            erg = ERGGraph(
                V=["table:jsh_role", "principal:tenantId"],
                E_explicit=[],
                E_implicit=[],
                Evidence={},
                expected_infer_scope={},
                rebac_pairs=[_pair(rbps[0], "jsh_role")],
            )

            result = detect_mrbpc(facts, sql_statements, rbps, erg, {"tenantId": {"tenantId"}}, ReviewerClient(mode="none"))

        endpoint = result["endpoints"][0]
        self.assertEqual(endpoint["endpoint"], "PUT /role/update (RoleController#update)")
        self.assertTrue(endpoint["is_mrbpc"])
        self.assertIn("jsh_role", endpoint["NeedCheckResources"])
        self.assertIn("jsh_role", endpoint["MissingResources"])
        self.assertIn("prop:jsh_role#tenantId@jsh_role", endpoint["MissingChecks"])

    def test_missing_check_detected_for_related_write_resource(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "DepotController.java").write_text(
                textwrap.dedent(
                    """\
                    package com.demo;
                    import org.springframework.web.bind.annotation.*;
                    @RestController
                    @RequestMapping("/depot")
                    public class DepotController {
                        private DepotMapper depotMapper;
                        @PostMapping("/update")
                        public String update() {
                            depotMapper.update();
                            return "ok";
                        }
                    }
                    interface DepotMapper { int update(); }
                    """
                ),
                encoding="utf-8",
            )
            (root / "DepotMapper.xml").write_text(
                textwrap.dedent(
                    """\
                    <mapper namespace="com.demo.DepotMapper">
                      <update id="update">
                        update jsh_depot set name = 'x'
                      </update>
                    </mapper>
                    """
                ),
                encoding="utf-8",
            )

            scan = scan_codebase(str(root))
            facts = analyze_java_sources(scan)
            sql_statements = parse_sql_files(scan.xml_files)
            rbps = [
                RBPItem(entity_id="tenant_id", principal_attr="tenantId", resource="jsh_depot_head", resource_attr="tenant_id", code_var_param="tenantId", evidence=[Evidence(file=str(root / "x.java"), line=1, kind="code")]),
            ]
            cei_items = []
            erg = build_erg(
                cei_items,
                [
                    SQLStatement(
                        file=str(root / "Join.xml"),
                        start_line=1,
                        end_line=1,
                        kind="select",
                        tables=["jsh_depot", "jsh_depot_head"],
                        alias_map={"d": "jsh_depot", "h": "jsh_depot_head"},
                        conditions=[],
                        expanded_sql="select * from jsh_depot d join jsh_depot_head h on h.id = d.head_id",
                    )
                ] + sql_statements,
                rbps,
                {},
            )["_erg"]

            result = detect_mrbpc(facts, sql_statements, rbps, erg, {}, ReviewerClient(mode="none"))

        endpoint = result["endpoints"][0]
        self.assertTrue(endpoint["is_mrbpc"])
        self.assertIn("prop:jsh_depot_head#tenantId@jsh_depot", endpoint["MissingChecks"])

    def test_alternative_admin_guard_avoids_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "UserController.java").write_text(
                textwrap.dedent(
                    """\
                    package com.demo;
                    import org.springframework.web.bind.annotation.*;
                    @RestController
                    @RequestMapping("/user")
                    public class UserController {
                        private UserMapper userMapper;
                        @PostMapping("/update")
                        @PreAuthorize("hasRole('ADMIN')")
                        public String update() {
                            userMapper.update();
                            return "ok";
                        }
                    }
                    interface UserMapper { int update(); }
                    """
                ),
                encoding="utf-8",
            )
            (root / "UserMapper.xml").write_text(
                textwrap.dedent(
                    """\
                    <mapper namespace="com.demo.UserMapper">
                      <update id="update">
                        update sys_user set name = 'x'
                      </update>
                    </mapper>
                    """
                ),
                encoding="utf-8",
            )
            scan = scan_codebase(str(root))
            facts = analyze_java_sources(scan)
            sql_statements = parse_sql_files(scan.xml_files)
            rbps = [
                RBPItem(entity_id="tenant_id", principal_attr="tenantId", resource="sys_user", resource_attr="tenant_id", code_var_param="tenantId", evidence=[Evidence(file=str(root / "x.java"), line=1, kind="code")]),
            ]
            erg = ERGGraph(
                V=["table:sys_user", "principal:tenantId"],
                E_explicit=[],
                E_implicit=[],
                Evidence={},
                expected_infer_scope={},
                rebac_pairs=[_pair(rbps[0], "sys_user")],
            )

            result = detect_mrbpc(facts, sql_statements, rbps, erg, {}, ReviewerClient(mode="none"))

        endpoint = result["endpoints"][0]
        self.assertFalse(endpoint["is_mrbpc"])
        self.assertIn("guard:adminOverride", endpoint["ExpectedChecks"])
        self.assertIn("guard:adminOverride", endpoint["ImplementedChecks"])

    def test_endpoint_wide_attribute_mention_does_not_count_as_implemented_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "UserController.java").write_text(
                textwrap.dedent(
                    """\
                    package com.demo;
                    import org.springframework.web.bind.annotation.*;
                    @RestController
                    @RequestMapping("/user")
                    public class UserController {
                        private UserMapper userMapper;
                        @PostMapping("/update")
                        public String update(LoginUser loginUser) {
                            Long tenantId = loginUser.getTenantId();
                            audit(tenantId);
                            userMapper.update();
                            return "ok";
                        }
                        private void audit(Long tenantId) {}
                    }
                    interface UserMapper { int update(); }
                    class LoginUser { Long getTenantId(){ return 1L; } }
                    """
                ),
                encoding="utf-8",
            )
            (root / "UserMapper.xml").write_text(
                textwrap.dedent(
                    """\
                    <mapper namespace="com.demo.UserMapper">
                      <update id="update">
                        update sys_user set name = 'x'
                      </update>
                    </mapper>
                    """
                ),
                encoding="utf-8",
            )

            scan = scan_codebase(str(root))
            facts = analyze_java_sources(scan)
            sql_statements = parse_sql_files(scan.xml_files)
            rbps = [
                RBPItem(
                    entity_id="tenant_id",
                    principal_attr="tenantId",
                    resource="sys_user",
                    resource_attr="tenant_id",
                    code_var_param="tenantId",
                    evidence=[Evidence(file=str(root / "seed.java"), line=1, kind="code")],
                ),
            ]
            erg = ERGGraph(
                V=["table:sys_user", "principal:tenantId"],
                E_explicit=[],
                E_implicit=[],
                Evidence={},
                expected_infer_scope={},
                rebac_pairs=[_pair(rbps[0], "sys_user")],
            )

            result = detect_mrbpc(facts, sql_statements, rbps, erg, {"tenantId": {"tenantId"}}, ReviewerClient(mode="none"))

        endpoint = result["endpoints"][0]
        self.assertTrue(endpoint["is_mrbpc"])
        self.assertEqual(endpoint["ImplementedChecks"], [])
        self.assertIn("prop:sys_user#tenantId@sys_user", endpoint["MissingChecks"])

    def test_union_expected_expression_contains_or(self) -> None:
        sql_statement = SQLStatement(
            file="/tmp/U.xml",
            start_line=1,
            end_line=6,
            kind="select",
            tables=["sys_user"],
            alias_map={"u": "sys_user"},
            conditions=[
                SQLCondition(file="/tmp/U.xml", line=3, table="sys_user", column="tenant_id", param="tenantId", raw="tenant_id = #{tenantId}", param_path="tenantId", operator="=", placeholder_style="#{}"),
                SQLCondition(file="/tmp/U.xml", line=4, table="sys_user", column="dept_id", param="deptId", raw="dept_id = #{deptId}", param_path="deptId", operator="=", placeholder_style="#{}"),
            ],
            statement_id="list",
            expanded_sql="select * from sys_user where tenant_id = #{tenantId} union select * from sys_user where dept_id = #{deptId}",
        )
        rbps = [
            RBPItem(entity_id="tenant_id", principal_attr="tenantId", resource="sys_user", resource_attr="tenant_id", code_var_param="tenantId", evidence=[]),
            RBPItem(entity_id="dept_id", principal_attr="deptId", resource="sys_user", resource_attr="dept_id", code_var_param="deptId", evidence=[]),
        ]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "UserController.java").write_text(
                textwrap.dedent(
                    """\
                    package com.demo;
                    import org.springframework.web.bind.annotation.*;
                    @RestController
                    @RequestMapping("/user")
                    public class UserController {
                        private UserMapper userMapper;
                        @GetMapping("/list")
                        public String list() {
                            userMapper.list();
                            return "ok";
                        }
                    }
                    interface UserMapper { int list(); }
                    """
                ),
                encoding="utf-8",
            )
            scan = scan_codebase(str(root))
            facts = analyze_java_sources(scan)
            erg = ERGGraph(
                V=["table:sys_user"],
                E_explicit=[],
                E_implicit=[],
                Evidence={},
                expected_infer_scope={},
                rebac_pairs=[_pair(rbps[0], "sys_user"), _pair(rbps[1], "sys_user")],
            )
            result = detect_mrbpc(facts, [sql_statement], rbps, erg, {"tenantId": {"tenantId"}, "deptId": {"deptId"}}, ReviewerClient(mode="none"))

        endpoint = result["endpoints"][0]
        self.assertIn(" OR ", endpoint["ExpectedExpr"])

    def test_stage4_does_not_infer_expected_checks_without_stage3_pairs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "UserController.java").write_text(
                textwrap.dedent(
                    """\
                    package com.demo;
                    import org.springframework.web.bind.annotation.*;
                    @RestController
                    @RequestMapping("/user")
                    public class UserController {
                        private UserMapper userMapper;
                        @PostMapping("/update")
                        public String update() {
                            userMapper.update();
                            return "ok";
                        }
                    }
                    interface UserMapper { int update(); }
                    """
                ),
                encoding="utf-8",
            )
            (root / "UserMapper.xml").write_text(
                textwrap.dedent(
                    """\
                    <mapper namespace="com.demo.UserMapper">
                      <update id="update">
                        update sys_user set name = 'x'
                      </update>
                    </mapper>
                    """
                ),
                encoding="utf-8",
            )
            scan = scan_codebase(str(root))
            facts = analyze_java_sources(scan)
            sql_statements = parse_sql_files(scan.xml_files)
            rbps = [
                RBPItem(entity_id="tenant_id", principal_attr="tenantId", resource="sys_org", resource_attr="tenant_id", code_var_param="tenantId", evidence=[]),
            ]
            erg = ERGGraph(
                V=["table:sys_user", "table:sys_org", "principal:tenantId"],
                E_explicit=[],
                E_implicit=[],
                Evidence={},
                expected_infer_scope={"scope_nodes": ["table:sys_user", "table:sys_org"]},
                rebac_pairs=[],
            )

            result = detect_mrbpc(facts, sql_statements, rbps, erg, {"tenantId": {"tenantId"}}, ReviewerClient(mode="none"))

        endpoint = result["endpoints"][0]
        self.assertEqual(endpoint["ExpectedChecks"], [])
        self.assertFalse(endpoint["is_mrbpc"])


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import tempfile
import textwrap
import unittest
from pathlib import Path

from mrbpc_codex.checks import discover_crbp_rbp
from mrbpc_codex.java_flow import analyze_java_sources
from mrbpc_codex.source_scan import scan_codebase
from mrbpc_codex.sql_mybatis import parse_sql_files


class DiscoveryTests(unittest.TestCase):
    def test_extract_crbp_and_rbp_from_session_and_sql(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "UserMapper.java").write_text(
                textwrap.dedent(
                    """\
                    package com.demo;
                    import org.apache.ibatis.annotations.Param;
                    public interface UserMapper {
                        int list(@Param("tenantId") Long tenantId);
                    }
                    """
                ),
                encoding="utf-8",
            )
            (root / "UserService.java").write_text(
                textwrap.dedent(
                    """\
                    package com.demo;
                    public class UserService {
                        private UserMapper userMapper;
                        public void run(LoginUser loginUser) {
                            Long tenantId = loginUser.getTenantId();
                            if (tenantId != null) {
                                userMapper.list(tenantId);
                            }
                        }
                    }
                    class LoginUser { Long getTenantId(){ return 1L; } }
                    """
                ),
                encoding="utf-8",
            )
            (root / "UserMapper.xml").write_text(
                textwrap.dedent(
                    """\
                    <mapper namespace="com.demo.UserMapper">
                      <select id="list" resultType="long">
                        select id from sys_user where tenant_id = #{tenantId}
                      </select>
                    </mapper>
                    """
                ),
                encoding="utf-8",
            )

            scan = scan_codebase(str(root))
            facts = analyze_java_sources(scan)
            sql_statements = parse_sql_files(scan.xml_files)
            result = discover_crbp_rbp(facts, sql_statements)

        self.assertIn("tenantId", result["crbp_descriptions"])
        self.assertTrue(result["crbps"])
        self.assertEqual(result["param_to_property"]["tenantId"], ["tenantId"])
        rbp = result["rbps"][0]
        self.assertEqual(rbp["resource"], "sys_user")
        self.assertEqual(rbp["resource_attr"], "tenant_id")
        self.assertEqual(rbp["principal_attr"], "tenantId")

    def test_do_not_bind_unrelated_principal_by_name_collision(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "MenuMapper.java").write_text(
                textwrap.dedent(
                    """\
                    package com.demo;
                    import org.apache.ibatis.annotations.Param;
                    public interface MenuMapper {
                        int list(@Param("topMenuId") Long topMenuId);
                    }
                    """
                ),
                encoding="utf-8",
            )
            (root / "MenuService.java").write_text(
                textwrap.dedent(
                    """\
                    package com.demo;
                    public class MenuService {
                        private MenuMapper menuMapper;
                        public void run(SessionUser sessionUser) {
                            Long userId = sessionUser.getUserId();
                            Long topMenuId = sessionUser.getTopMenuId();
                            menuMapper.list(topMenuId);
                        }
                    }
                    class SessionUser {
                        Long getUserId(){ return 1L; }
                        Long getTopMenuId(){ return 2L; }
                    }
                    """
                ),
                encoding="utf-8",
            )
            (root / "MenuMapper.xml").write_text(
                textwrap.dedent(
                    """\
                    <mapper namespace="com.demo.MenuMapper">
                      <select id="list" resultType="long">
                        select menu_id from blade_top_menu_setting where top_menu_id = #{topMenuId}
                      </select>
                    </mapper>
                    """
                ),
                encoding="utf-8",
            )

            scan = scan_codebase(str(root))
            facts = analyze_java_sources(scan)
            sql_statements = parse_sql_files(scan.xml_files)
            result = discover_crbp_rbp(facts, sql_statements)

        attrs = {item["principal_attr"] for item in result["rbps"] if item["resource_attr"] == "top_menu_id"}
        self.assertIn("topMenuId", attrs)
        self.assertNotIn("userId", attrs)


if __name__ == "__main__":
    unittest.main()

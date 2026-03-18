from __future__ import annotations

import tempfile
import textwrap
import unittest
from pathlib import Path

from mrbpc_codex.cei import build_cei
from mrbpc_codex.java_flow import analyze_java_sources
from mrbpc_codex.reviewer import ReviewerClient
from mrbpc_codex.source_scan import scan_codebase
from mrbpc_codex.sql_mybatis import parse_sql_files


class CEITests(unittest.TestCase):
    def test_build_cei_aligns_sql_mapper_and_code(self) -> None:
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
                    class LoginUser { Long getTenantId(){ return 1L; } }
                    public class UserService {
                        private UserMapper userMapper;
                        public void run(LoginUser loginUser) {
                            Long tenantId = loginUser.getTenantId();
                            userMapper.list(tenantId);
                        }
                    }
                    """
                ),
                encoding="utf-8",
            )
            (root / "UserMapper.xml").write_text(
                textwrap.dedent(
                    """\
                    <mapper namespace="com.demo.UserMapper">
                      <resultMap id="userMap" type="com.demo.UserRecord">
                        <result column="tenant_id" property="tenantId"/>
                      </resultMap>
                      <select id="list" resultMap="userMap">
                        select tenant_id from sys_user where tenant_id = #{tenantId}
                      </select>
                    </mapper>
                    """
                ),
                encoding="utf-8",
            )

            scan = scan_codebase(str(root))
            facts = analyze_java_sources(scan)
            sql_statements = parse_sql_files(scan.xml_files)
            result = build_cei(facts, sql_statements, ReviewerClient(mode="none"))

        self.assertTrue(result["cei"])
        item = next(entry for entry in result["cei"] if entry["table.column"] == "sys_user.tenant_id")
        self.assertEqual(item["object.field"], "tenantId")
        self.assertTrue(item["code.var/param"])
        self.assertGreaterEqual(result["cei_meta"]["rule_aligned"], 1)


if __name__ == "__main__":
    unittest.main()

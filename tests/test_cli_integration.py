from __future__ import annotations

import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CLIIntegrationTests(unittest.TestCase):
    def _write_fixture(self, root: Path) -> None:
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
                    public String list(LoginUser loginUser) {
                        Long tenantId = loginUser.getTenantId();
                        return String.valueOf(userMapper.list(tenantId));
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
                  <select id="list">
                    select id from sys_user where tenant_id = #{tenantId}
                  </select>
                </mapper>
                """
            ),
            encoding="utf-8",
        )

    def _write_risky_fixture(self, root: Path) -> None:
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

    def test_full_pipeline_and_resume(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            out_dir = Path(td) / "out"
            repo.mkdir()
            self._write_fixture(repo)
            env = dict(os.environ)
            env["PYTHONPATH"] = str(ROOT / "src")
            cmd = [
                "python3",
                "-m",
                "mrbpc_codex.cli",
                "full-pipeline",
                "--codebase",
                str(repo),
                "--out-dir",
                str(out_dir),
                "--reviewer",
                "llm-chat",
                "--erg-html",
            ]
            subprocess.run(cmd, cwd=str(ROOT), env=env, check=True)
            subprocess.run(cmd, cwd=str(ROOT), env=env, check=True)

            for name in ["01_crbp_rbp.json", "02_cei.json", "03_erg.json", "04_mrbpc.json", "MRBPC_REPORT.md", "WORKFLOW_STATE.json", "ERG.html"]:
                self.assertTrue((out_dir / name).exists(), name)
            state = json.loads((out_dir / "WORKFLOW_STATE.json").read_text(encoding="utf-8"))
            self.assertEqual(state["stages"]["rbp-discovery"]["status"], "completed")
            report = json.loads((out_dir / "04_mrbpc.json").read_text(encoding="utf-8"))
            self.assertIn(report["summary"]["review_status"], {"skipped_fallback", "not_requested", "reviewed"})

    def test_individual_workflows_emit_expected_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            self._write_fixture(repo)
            env = dict(os.environ)
            env["PYTHONPATH"] = str(ROOT / "src")

            rbp_out = Path(td) / "rbp"
            subprocess.run(
                [
                    "python3",
                    "-m",
                    "mrbpc_codex.cli",
                    "rbp-discovery",
                    "--codebase",
                    str(repo),
                    "--out-dir",
                    str(rbp_out),
                    "--reviewer",
                    "none",
                ],
                cwd=str(ROOT),
                env=env,
                check=True,
            )
            self.assertTrue((rbp_out / "01_crbp_rbp.json").exists())

            cei_out = Path(td) / "cei"
            subprocess.run(
                [
                    "python3",
                    "-m",
                    "mrbpc_codex.cli",
                    "cei-erg-build",
                    "--codebase",
                    str(repo),
                    "--out-dir",
                    str(cei_out),
                    "--reviewer",
                    "none",
                    "--erg-html",
                ],
                cwd=str(ROOT),
                env=env,
                check=True,
            )
            self.assertTrue((cei_out / "02_cei.json").exists())
            self.assertTrue((cei_out / "03_erg.json").exists())
            self.assertTrue((cei_out / "ERG.html").exists())

            detect_out = Path(td) / "detect"
            subprocess.run(
                [
                    "python3",
                    "-m",
                    "mrbpc_codex.cli",
                    "mrbpc-detect",
                    "--codebase",
                    str(repo),
                    "--out-dir",
                    str(detect_out),
                    "--reviewer",
                    "none",
                ],
                cwd=str(ROOT),
                env=env,
                check=True,
            )
            self.assertTrue((detect_out / "04_mrbpc.json").exists())
            self.assertTrue((detect_out / "MRBPC_REPORT.md").exists())

    def test_run_workflow_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            out_dir = Path(td) / "out"
            repo.mkdir()
            self._write_fixture(repo)
            completed = subprocess.run(
                [
                    "bash",
                    str(ROOT / "scripts" / "run_workflow.sh"),
                    "full-pipeline",
                    "--codebase",
                    str(repo),
                    "--out-dir",
                    str(out_dir),
                    "--dry-run",
                ],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("## Runtime Input", completed.stdout)
            self.assertIn(str(repo), completed.stdout)

    def test_release_clean_strips_risk_entries_from_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            raw_out = Path(td) / "raw"
            clean_out = Path(td) / "clean"
            repo.mkdir()
            self._write_risky_fixture(repo)
            env = dict(os.environ)
            env["PYTHONPATH"] = str(ROOT / "src")

            base_cmd = [
                "python3",
                "-m",
                "mrbpc_codex.cli",
                "mrbpc-detect",
                "--codebase",
                str(repo),
                "--reviewer",
                "none",
            ]

            subprocess.run(
                base_cmd + ["--out-dir", str(raw_out)],
                cwd=str(ROOT),
                env=env,
                check=True,
            )
            raw_report = json.loads((raw_out / "04_mrbpc.json").read_text(encoding="utf-8"))
            self.assertGreater(raw_report["summary"]["vulnerable_endpoints"], 0)
            self.assertTrue(raw_report["findings"])

            subprocess.run(
                base_cmd + ["--out-dir", str(clean_out), "--release-clean"],
                cwd=str(ROOT),
                env=env,
                check=True,
            )

            clean_report = json.loads((clean_out / "04_mrbpc.json").read_text(encoding="utf-8"))
            self.assertEqual(clean_report["summary"]["vulnerable_endpoints"], 0)
            self.assertEqual(clean_report["summary"]["vulnerable_endpoint_resource_pairs"], 0)
            self.assertEqual(clean_report["summary"]["dataflow_findings"], 0)
            self.assertEqual(clean_report["findings"], [])
            self.assertTrue(clean_report["endpoints"])
            self.assertTrue(all(not item["is_mrbpc"] for item in clean_report["endpoints"]))
            self.assertTrue(all(not item["MissingChecks"] for item in clean_report["endpoints"]))
            self.assertTrue(all(not item["MissingResources"] for item in clean_report["endpoints"]))

            markdown = (clean_out / "MRBPC_REPORT.md").read_text(encoding="utf-8")
            self.assertIn("- Vulnerable endpoints: 0", markdown)
            self.assertIn("- No MRBPC findings.", markdown)
            self.assertNotIn("MissingResources", markdown)


if __name__ == "__main__":
    unittest.main()

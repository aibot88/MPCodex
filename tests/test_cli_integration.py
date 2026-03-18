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


if __name__ == "__main__":
    unittest.main()

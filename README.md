# MPC x Codex

最小可跑的 `Codex + Python core + llm-chat reviewer` 骨架，用于在 `Java/Kotlin + MyBatis XML + SQL` 代码库中做：

- `MPC` 差分检测

## 安装

```bash
python3 -m pip install -e .
```

## 项目专属 Reviewer / LangSmith

```bash
cp .env.local.example .env.local
# 填写 MPC_LLM_* 和 LANGSMITH_API_KEY
source scripts/load_project_env.sh
```

- `MPC_LLM_BASE_URL` / `MPC_LLM_API_KEY` / `MPC_LLM_MODEL` 用于 Python reviewer 和 `llm-chat` MCP server。
- 配置 `LANGSMITH_API_KEY` 后，OpenAI-compatible 调用会自动通过 LangSmith tracing。
- 未配置 LangSmith 时，reviewer 仍可调用模型，只是不上传 trace。

## Python CLI

```bash
source scripts/load_project_env.sh
python3 -m MPC_codex.cli full-pipeline \
  --codebase /path/to/target \
  --out-dir /path/to/output \
  --reviewer llm-chat \
  --erg-html
```

## Codex Workflow

```bash
source scripts/load_project_env.sh
bash scripts/install_codex_fast.sh
bash scripts/setup_mcp_llm_chat.sh
bash scripts/run_workflow.sh full-pipeline --codebase /path/to/target --out-dir /path/to/output
```

## 输出

- `01_crbp_rbp.json`
- `02_cei.json`
- `03_erg.json`
- `04_MPC.json`
- `MPC_REPORT.md`
- `ERG.html`（可选）
- `WORKFLOW_STATE.json`

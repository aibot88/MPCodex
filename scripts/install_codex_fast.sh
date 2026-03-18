#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CODEX_HOME="${CODEX_HOME:-$HOME/.codex}"
TARGET_DIR="${CODEX_HOME}/skills/mrbpc"

mkdir -p "$TARGET_DIR"
rsync -a --delete "${REPO_ROOT}/skills/" "${TARGET_DIR}/"

echo "Installed MRBPC skills to: $TARGET_DIR"
echo "Next:"
echo "  1) cp .env.local.example .env.local  # fill reviewer / LangSmith config"
echo "  2) bash scripts/setup_mcp_llm_chat.sh"
echo "  3) bash scripts/run_workflow.sh full-pipeline --codebase /path/to/target --out-dir /path/to/output"

#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SERVER_PY="${REPO_ROOT}/mcp-servers/llm-chat/server.py"
ENV_FILE="${REPO_ROOT}/.env.local"

if [[ ! -f "$SERVER_PY" ]]; then
  echo "Cannot find MCP server: $SERVER_PY" >&2
  exit 1
fi

if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

LLM_API_KEY="${LLM_API_KEY:-${MRBPC_LLM_API_KEY:-}}"
LLM_BASE_URL="${LLM_BASE_URL:-${MRBPC_LLM_BASE_URL:-https://api.openai.com/v1}}"
LLM_MODEL="${LLM_MODEL:-${MRBPC_LLM_MODEL:-deepseek-chat}}"
LANGSMITH_TRACING="${LANGSMITH_TRACING:-${LANGCHAIN_TRACING_V2:-}}"
LANGSMITH_PROJECT="${LANGSMITH_PROJECT:-mrbpc-codex}"

if [[ -z "${LLM_API_KEY:-}" ]]; then
  echo "LLM_API_KEY is required." >&2
  echo "Example:"
  echo "  cp .env.local.example .env.local"
  echo "  # then fill MRBPC_LLM_API_KEY / MRBPC_LLM_BASE_URL / MRBPC_LLM_MODEL"
  exit 1
fi

codex mcp remove llm-chat >/dev/null 2>&1 || true
codex mcp add llm-chat \
  --env "LLM_API_KEY=${LLM_API_KEY}" \
  --env "LLM_BASE_URL=${LLM_BASE_URL}" \
  --env "LLM_MODEL=${LLM_MODEL}" \
  --env "MRBPC_LLM_API_KEY=${LLM_API_KEY}" \
  --env "MRBPC_LLM_BASE_URL=${LLM_BASE_URL}" \
  --env "MRBPC_LLM_MODEL=${LLM_MODEL}" \
  --env "LANGSMITH_TRACING=${LANGSMITH_TRACING}" \
  --env "LANGCHAIN_TRACING_V2=${LANGSMITH_TRACING}" \
  --env "LANGSMITH_PROJECT=${LANGSMITH_PROJECT}" \
  --env "LANGSMITH_API_KEY=${LANGSMITH_API_KEY:-}" \
  -- python3 "$SERVER_PY"

echo "Added MCP server: llm-chat"
echo "  LLM_BASE_URL=${LLM_BASE_URL}"
echo "  LLM_MODEL=${LLM_MODEL}"
echo "  LANGSMITH_TRACING=${LANGSMITH_TRACING:-false}"
echo "  LANGSMITH_PROJECT=${LANGSMITH_PROJECT}"
echo "Verify with: codex mcp list"

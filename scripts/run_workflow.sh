#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage:
  run_workflow.sh <workflow> --codebase /path/to/codebase --out-dir /path/to/output [--focus-endpoint x] [--reviewer llm-chat|none] [--erg-html] [--release-clean] [--dry-run] [-- ...codex exec args]

Workflows:
  rbp-discovery
  cei-erg-build
  mrbpc-detect
  full-pipeline
USAGE
}

if [[ $# -lt 1 ]]; then
  usage
  exit 1
fi

WORKFLOW="$1"
shift
CODEBASE=""
OUT_DIR=""
FOCUS_ENDPOINT=""
REVIEWER="llm-chat"
ERG_HTML="false"
DRY_RUN="false"
RELEASE_CLEAN="false"
EXTRA_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --codebase)
      CODEBASE="${2:-}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    --focus-endpoint)
      FOCUS_ENDPOINT="${2:-}"
      shift 2
      ;;
    --reviewer)
      REVIEWER="${2:-}"
      shift 2
      ;;
    --erg-html)
      ERG_HTML="true"
      shift
      ;;
    --release-clean)
      RELEASE_CLEAN="true"
      shift
      ;;
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    --)
      shift
      EXTRA_ARGS=("$@")
      break
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [[ -z "$CODEBASE" || -z "$OUT_DIR" ]]; then
  usage
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROMPT_FILE="${REPO_ROOT}/prompts/${WORKFLOW}.md"

if [[ ! -f "$PROMPT_FILE" ]]; then
  echo "Unknown workflow: $WORKFLOW" >&2
  exit 1
fi

compose_prompt() {
  cat "$PROMPT_FILE"
  echo
  echo "## Runtime Input"
  echo "- workflow: ${WORKFLOW}"
  echo "- codebase: ${CODEBASE}"
  echo "- out_dir: ${OUT_DIR}"
  echo "- reviewer: ${REVIEWER}"
  echo "- focus_endpoint: ${FOCUS_ENDPOINT:-<none>}"
  echo "- erg_html: ${ERG_HTML}"
  echo "- release_clean: ${RELEASE_CLEAN}"
}

if [[ "$DRY_RUN" == "true" ]]; then
  compose_prompt
  exit 0
fi

compose_prompt | codex exec -C "$CODEBASE" "${EXTRA_ARGS[@]}" -

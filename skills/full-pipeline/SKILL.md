# MRBPC Skill: Full Pipeline

## Goal
Run the full pipeline with resumable state.

## Steps
1. Read `WORKFLOW_STATE.json` if it exists.
2. Run:
   `python3 -m mrbpc_codex.cli full-pipeline --codebase "$CODEBASE" --out-dir "$OUT_DIR" --reviewer "$REVIEWER"`
3. Verify stage JSON files, `MRBPC_REPORT.md`, and optional `ERG.html`.
4. Do not overwrite completed stages unless the CLI decides they are stale or missing.

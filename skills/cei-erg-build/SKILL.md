# MRBPC Skill: CEI + ERG Build

## Goal
Run stage 2 and stage 3, producing `02_cei.json` and `03_erg.json`.

## Steps
1. Ensure stage 1 output exists or rerun it through the Python CLI.
2. Run:
   `python3 -m mrbpc_codex.cli cei-erg-build --codebase "$CODEBASE" --out-dir "$OUT_DIR" --reviewer "$REVIEWER"`
3. If `ERG_HTML=true`, verify `ERG.html` exists.

# MRBPC Skill: MRBPC Detect

## Goal
Run the detection stage and produce the final JSON and Markdown outputs.

## Steps
1. Ensure `01_crbp_rbp.json`, `02_cei.json`, and `03_erg.json` are present or regenerated.
2. Run:
   `python3 -m mrbpc_codex.cli mrbpc-detect --codebase "$CODEBASE" --out-dir "$OUT_DIR" --reviewer "$REVIEWER"`
3. If a focus endpoint is supplied, pass `--focus-endpoint` through unchanged.

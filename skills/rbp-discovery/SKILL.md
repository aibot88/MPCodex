# MRBPC Skill: RBP Discovery

## Goal
Run stage 1 of the MRBPC pipeline and persist `01_crbp_rbp.json`.

## Steps
1. Ensure the repository root is the current working directory.
2. Run:
   `python3 -m mrbpc_codex.cli rbp-discovery --codebase "$CODEBASE" --out-dir "$OUT_DIR" --reviewer "$REVIEWER"`
3. Confirm the JSON contains `crbps`, `crbp_descriptions`, `rbps`, and `evidence`.

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict


STAGE_OUTPUTS = {
    "rbp-discovery": "01_crbp_rbp.json",
    "cei": "02_cei.json",
    "erg": "03_erg.json",
    "mrbpc": "04_mrbpc.json",
}


class WorkflowState:
    def __init__(self, workflow: str, codebase: str, out_dir: str) -> None:
        self.workflow = workflow
        self.codebase = codebase
        self.out_dir = out_dir
        self.stages: Dict[str, Dict[str, str]] = {}

    def to_dict(self) -> Dict[str, object]:
        return {
            "workflow": self.workflow,
            "codebase": self.codebase,
            "out_dir": self.out_dir,
            "stages": self.stages,
        }

    def mark_stage(self, stage_name: str, status: str, output_path: str) -> None:
        self.stages[stage_name] = {"status": status, "output": output_path}

    def is_complete(self, stage_name: str) -> bool:
        info = self.stages.get(stage_name, {})
        return info.get("status") == "completed" and Path(info.get("output", "")).exists()


def state_path(out_dir: str) -> Path:
    return Path(out_dir) / "WORKFLOW_STATE.json"


def load_state(out_dir: str) -> WorkflowState:
    path = state_path(out_dir)
    if not path.exists():
        return WorkflowState(workflow="full-pipeline", codebase="", out_dir=out_dir)
    payload = json.loads(path.read_text(encoding="utf-8"))
    state = WorkflowState(
        workflow=payload.get("workflow", "full-pipeline"),
        codebase=payload.get("codebase", ""),
        out_dir=payload.get("out_dir", out_dir),
    )
    state.stages = payload.get("stages", {}) or {}
    return state


def save_state(state: WorkflowState) -> None:
    path = state_path(state.out_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")

from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Dict, List, Sequence, Tuple

from .llm_client import chat_completion, extract_text


class ReviewerClient:
    def __init__(self, mode: str = "llm-chat") -> None:
        self.mode = mode

    def review_cei_candidates(self, candidates: Sequence[Dict[str, object]]) -> Tuple[List[Dict[str, object]], str]:
        if self.mode == "none" or not candidates:
            return [], "not_requested" if self.mode == "none" else "no_candidates"
        payload = {
            "task": "Review ambiguous CEI links. Return only supported links with anchors.",
            "candidates": list(candidates),
        }
        response = self._invoke(payload)
        if response is None:
            return [], "skipped_fallback"
        accepted = response.get("accepted_links", []) if isinstance(response, dict) else []
        if not isinstance(accepted, list):
            accepted = []
        return accepted, "reviewed"

    def review_findings(self, findings: Sequence[Dict[str, object]]) -> str:
        if self.mode == "none":
            return "not_requested"
        if not findings:
            return "not_requested"
        payload = {
            "task": "Review MRBPC findings. Keep only findings supported by endpoint, resource, and missing check evidence.",
            "findings": list(findings),
        }
        response = self._invoke(payload)
        return "reviewed" if response is not None else "skipped_fallback"

    def _invoke(self, payload: Dict[str, object]) -> Dict[str, object]:
        if self.mode != "llm-chat":
            return None
        command = os.environ.get("MRBPC_REVIEWER_COMMAND", "").strip()
        if command:
            return _invoke_custom_command(command, payload)
        response = _invoke_openai_compatible(payload)
        if response is not None:
            return response
        codex = shutil.which("codex")
        if not codex:
            return None
        return None


def _invoke_custom_command(command: str, payload: Dict[str, object]) -> Dict[str, object]:
    try:
        completed = subprocess.run(
            command,
            input=json.dumps(payload, ensure_ascii=False),
            text=True,
            shell=True,
            capture_output=True,
            check=False,
        )
    except OSError:
        return None
    if completed.returncode != 0 or not completed.stdout.strip():
        return None
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError:
        return None


def _invoke_openai_compatible(payload: Dict[str, object]) -> Dict[str, object]:
    prompt = json.dumps(payload, ensure_ascii=False, indent=2)
    response_schema = (
        '{"accepted_links":[{"from":"node","to":"node","evidence":"anchor"}]}'
        if "candidates" in payload
        else '{"accepted_findings":[{"endpoint":"...","reason":"supported"}]}'
    )
    response = chat_completion(
        messages=[
            {
                "role": "system",
                "content": (
                    "You are a strict security review assistant. "
                    "Return only valid JSON. "
                    "Do not invent unsupported links or findings. "
                    f"Use this response shape: {response_schema}"
                ),
            },
            {
                "role": "user",
                "content": prompt,
            },
        ],
        max_tokens=1200,
        temperature=0.0,
    )
    if response is None:
        return None
    content = extract_text(response)
    return _extract_json(content)


def _extract_json(content: str) -> Dict[str, object]:
    if not content.strip():
        return None
    try:
        parsed = json.loads(content)
    except json.JSONDecodeError:
        start = content.find("{")
        end = content.rfind("}")
        if start < 0 or end <= start:
            return None
        try:
            parsed = json.loads(content[start : end + 1])
        except json.JSONDecodeError:
            return None
    return parsed if isinstance(parsed, dict) else None

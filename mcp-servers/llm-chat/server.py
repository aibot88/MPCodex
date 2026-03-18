from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from typing import Any, Dict


REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


try:
    from mcp.server.fastmcp import FastMCP
except ImportError as exc:  # pragma: no cover
    raise SystemExit("Please install optional dependency: pip install 'mrbpc-codex[mcp]'") from exc

from mrbpc_codex.llm_client import chat_completion, extract_text, resolve_llm_config


mcp = FastMCP("llm-chat")


def _chat_completion(payload: Dict[str, Any]) -> Dict[str, Any]:
    config = resolve_llm_config()
    if config is None:
        raise RuntimeError("LLM_API_KEY is required")
    response = chat_completion(
        messages=payload.get("messages", []) or [],
        model=payload.get("model") or config.model,
        max_tokens=int(payload.get("max_tokens", 800) or 800),
        temperature=float(payload.get("temperature", 0.0) or 0.0),
    )
    if response is None:
        raise RuntimeError("llm-chat invocation failed")
    return response


@mcp.tool()
def chat(prompt: str, system: str = "", temperature: float = 0.0, max_tokens: int = 800) -> Dict[str, Any]:
    config = resolve_llm_config()
    model = config.model if config is not None else os.environ.get("LLM_MODEL", "deepseek-chat")
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    payload = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    response = _chat_completion(payload)
    return {
        "model": response.get("model", model),
        "content": extract_text(response),
        "raw": response,
    }


if __name__ == "__main__":  # pragma: no cover
    mcp.run()

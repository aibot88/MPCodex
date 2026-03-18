from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Any, Dict, Optional, Sequence


TRUTHY = {"1", "true", "yes", "on"}


@dataclass
class LLMConfig:
    api_key: str
    base_url: str
    model: str
    timeout_seconds: float = 120.0


def resolve_llm_config() -> Optional[LLMConfig]:
    api_key = (os.environ.get("MRBPC_LLM_API_KEY") or os.environ.get("LLM_API_KEY") or "").strip()
    if not api_key:
        return None
    base_url = (os.environ.get("MRBPC_LLM_BASE_URL") or os.environ.get("LLM_BASE_URL") or "https://api.openai.com/v1").strip()
    model = (os.environ.get("MRBPC_LLM_MODEL") or os.environ.get("LLM_MODEL") or "deepseek-chat").strip()
    timeout_raw = (os.environ.get("MRBPC_LLM_TIMEOUT_SECONDS") or os.environ.get("LLM_TIMEOUT_SECONDS") or "120").strip()
    try:
        timeout_seconds = float(timeout_raw)
    except ValueError:
        timeout_seconds = 120.0
    return LLMConfig(
        api_key=api_key,
        base_url=base_url.rstrip("/"),
        model=model,
        timeout_seconds=max(timeout_seconds, 1.0),
    )


def chat_completion(
    *,
    messages: Sequence[Dict[str, Any]],
    model: Optional[str] = None,
    max_tokens: int = 800,
    temperature: float = 0.0,
) -> Optional[Dict[str, Any]]:
    config = resolve_llm_config()
    if config is None:
        return None
    try:
        from openai import OpenAI
    except ImportError:
        return None

    client = OpenAI(api_key=config.api_key, base_url=config.base_url, timeout=config.timeout_seconds)
    client = _wrap_with_langsmith(client)

    try:
        response = client.chat.completions.create(
            model=model or config.model,
            messages=list(messages),
            max_tokens=max_tokens,
            temperature=temperature,
        )
    except Exception:
        return None
    if hasattr(response, "model_dump"):
        return response.model_dump()
    if isinstance(response, dict):
        return response
    return None


def extract_text(response: Dict[str, Any]) -> str:
    choices = response.get("choices", []) or []
    if not choices:
        return ""
    message = choices[0].get("message", {}) or {}
    content = message.get("content", "")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        chunks = [part.get("text", "") for part in content if isinstance(part, dict)]
        return "".join(chunks)
    return str(content or "")


def langsmith_enabled() -> bool:
    tracing_flag = (os.environ.get("LANGSMITH_TRACING") or os.environ.get("LANGCHAIN_TRACING_V2") or "").strip().lower()
    if tracing_flag and tracing_flag not in TRUTHY:
        return False
    return bool((os.environ.get("LANGSMITH_API_KEY") or "").strip())


def _wrap_with_langsmith(client: Any) -> Any:
    if not langsmith_enabled():
        return client
    try:
        from langsmith.wrappers import wrap_openai
    except ImportError:
        return client
    try:
        return wrap_openai(client)
    except Exception:
        return client

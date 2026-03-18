#!/usr/bin/env python3
"""Publish a local Markdown report to Feishu Doc and emit a result JSON."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path


def _load_simple_env(path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.exists():
        return data
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        data[key.strip()] = val.strip().strip('"').strip("'")
    return data


def _http_json(
    method: str,
    url: str,
    *,
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
) -> dict:
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    body = None
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url=url, method=method, headers=req_headers, data=body)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} on {url}: {raw}") from exc


def _must_ok(resp: dict, action: str) -> dict:
    code = resp.get("code")
    if code != 0:
        raise RuntimeError(
            f"{action} failed: code={code}, msg={resp.get('msg')}, "
            f"error={resp.get('error') or resp.get('data')}"
        )
    return resp


def _derive_title(markdown_text: str, fallback: str) -> str:
    for line in markdown_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            return stripped.lstrip("#").strip() or fallback
        return stripped[:120]
    return fallback


def _first_heading(markdown_text: str) -> tuple[int, str] | None:
    for idx, line in enumerate(markdown_text.splitlines()):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            return idx, stripped.lstrip("#").strip()
        return None
    return None


def _split_line(line: str, max_chars: int) -> list[str]:
    if len(line) <= max_chars:
        return [line]
    chunks = []
    start = 0
    while start < len(line):
        chunks.append(line[start : start + max_chars])
        start += max_chars
    return chunks


def _chunk_list(items: list[dict], chunk_size: int) -> list[list[dict]]:
    return [items[i : i + chunk_size] for i in range(0, len(items), chunk_size)]


def _build_paragraph_blocks(markdown_text: str, max_line_chars: int) -> list[dict]:
    blocks: list[dict] = []
    lines = markdown_text.splitlines()
    if not lines:
        lines = [""]
    for line in lines:
        for segment in _split_line(line, max_line_chars):
            blocks.append(
                {
                    "block_type": 2,
                    "text": {
                        "elements": [{"text_run": {"content": segment}}],
                    },
                }
            )
    return blocks


def publish_markdown(
    *,
    markdown_path: Path,
    title: str | None,
    output_json: Path | None,
    env_file: Path | None,
    batch_size: int,
    max_line_chars: int,
    dedupe_title_from_body: bool,
) -> dict:
    env: dict[str, str] = {}
    if env_file:
        env.update(_load_simple_env(env_file))
    env.update(os.environ)

    app_id = env.get("CTI_FEISHU_APP_ID") or env.get("FEISHU_APP_ID")
    app_secret = env.get("CTI_FEISHU_APP_SECRET") or env.get("FEISHU_APP_SECRET")
    domain = (env.get("CTI_FEISHU_DOMAIN") or env.get("FEISHU_DOMAIN") or "https://open.feishu.cn").rstrip("/")

    if not app_id or not app_secret:
        raise RuntimeError("Missing Feishu credentials. Set CTI_FEISHU_APP_ID/CTI_FEISHU_APP_SECRET.")

    markdown_text = markdown_path.read_text(encoding="utf-8")
    final_title = title or _derive_title(
        markdown_text,
        f"{markdown_path.stem} {dt.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
    )

    token_resp = _must_ok(
        _http_json(
            "POST",
            f"{domain}/open-apis/auth/v3/tenant_access_token/internal",
            payload={"app_id": app_id, "app_secret": app_secret},
        ),
        "get tenant access token",
    )
    token = token_resp["tenant_access_token"]
    auth_headers = {"Authorization": f"Bearer {token}"}

    create_resp = _must_ok(
        _http_json(
            "POST",
            f"{domain}/open-apis/docx/v1/documents",
            headers=auth_headers,
            payload={"title": final_title},
        ),
        "create document",
    )
    doc = create_resp["data"]["document"]
    doc_id = doc["document_id"]

    content_for_blocks = markdown_text
    if dedupe_title_from_body:
        heading_meta = _first_heading(markdown_text)
        if heading_meta and (
            heading_meta[1] == final_title or f"# {heading_meta[1]}" == final_title
        ):
            lines = markdown_text.splitlines()
            del lines[heading_meta[0]]
            content_for_blocks = "\n".join(lines)

    blocks = _build_paragraph_blocks(content_for_blocks, max_line_chars=max_line_chars)
    chunks_written = 0
    for group in _chunk_list(blocks, batch_size):
        _must_ok(
            _http_json(
                "POST",
                f"{domain}/open-apis/docx/v1/documents/{doc_id}/blocks/{doc_id}/children",
                headers=auth_headers,
                payload={
                    "children": group,
                    "client_token": str(uuid.uuid4()),
                },
            ),
            "append document blocks",
        )
        chunks_written += 1

    result = {
        "ok": True,
        "doc_id": doc_id,
        "doc_url": f"https://www.feishu.cn/docx/{doc_id}",
        "fallback_url": f"https://my.feishu.cn/docx/{doc_id}",
        "source_markdown": str(markdown_path.resolve()),
        "title": final_title,
        "chunks_written": chunks_written,
        "generated_at": dt.datetime.now().isoformat(),
    }

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(
            json.dumps(result, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Publish markdown report to Feishu Doc.")
    parser.add_argument("markdown", type=Path, help="Local markdown file path.")
    parser.add_argument(
        "--title",
        type=str,
        default=None,
        help="Feishu doc title. Defaults to first heading or filename+timestamp.",
    )
    parser.add_argument("--output-json", type=Path, default=None, help="Where to write result JSON.")
    parser.add_argument(
        "--env-file",
        type=Path,
        default=Path("/Users/aibot/.claude-to-im/config.env"),
        help="Optional env file with CTI_FEISHU_* credentials.",
    )
    parser.add_argument("--batch-size", type=int, default=20, help="Paragraph blocks per API call.")
    parser.add_argument("--max-line-chars", type=int, default=900, help="Max chars per paragraph block.")
    parser.add_argument(
        "--dedupe-title-from-body",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="If title equals first markdown heading, remove that heading from body upload.",
    )
    args = parser.parse_args()

    try:
        result = publish_markdown(
            markdown_path=args.markdown,
            title=args.title,
            output_json=args.output_json,
            env_file=args.env_file,
            batch_size=args.batch_size,
            max_line_chars=args.max_line_chars,
            dedupe_title_from_body=args.dedupe_title_from_body,
        )
    except Exception as exc:  # noqa: BLE001
        print(
            json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2),
            file=sys.stderr,
        )
        return 1

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Dict, Sequence


def write_json(path: str, payload: Dict[str, object]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    clean_payload = {key: value for key, value in payload.items() if not key.startswith("_")}
    target.write_text(json.dumps(clean_payload, indent=2, ensure_ascii=False), encoding="utf-8")


def read_json(path: str) -> Dict[str, object]:
    target = Path(path)
    return json.loads(target.read_text(encoding="utf-8"))


def write_markdown(path: str, content: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def sanitize_stage4_for_release(stage4: Dict[str, object]) -> Dict[str, object]:
    if not isinstance(stage4, dict):
        return {}

    sanitized = deepcopy(stage4)
    endpoints = []
    for raw_item in sanitized.get("endpoints", []) or []:
        if not isinstance(raw_item, dict):
            continue
        item = dict(raw_item)
        item["MissingChecks"] = []
        item["MissingResources"] = []
        item["dataflows"] = []
        item["is_mrbpc"] = False
        endpoints.append(item)

    summary = dict(sanitized.get("summary", {}) or {})
    endpoint_count = len(endpoints) if endpoints else int(summary.get("endpoints", 0) or 0)
    summary["endpoints"] = endpoint_count
    summary["vulnerable_endpoints"] = 0
    summary["safe_endpoints"] = endpoint_count
    summary["vulnerable_endpoint_resource_pairs"] = 0
    summary["dataflow_findings"] = 0

    sanitized["summary"] = summary
    sanitized["endpoints"] = endpoints
    sanitized["findings"] = []
    sanitized["dataflows"] = []
    return sanitized


def render_report(
    stage1: Dict[str, object],
    stage2: Dict[str, object],
    stage3: Dict[str, object],
    stage4: Dict[str, object],
) -> str:
    summary = stage4.get("summary", {}) if isinstance(stage4, dict) else {}
    findings = stage4.get("findings", []) if isinstance(stage4, dict) else []
    lines = [
        "# MRBPC Report",
        "",
        "## Summary",
        "",
        f"- CRBPs: {len(stage1.get('crbps', []))}",
        f"- RBPs: {len(stage1.get('rbps', []))}",
        f"- CEI items: {len(stage2.get('cei', []))}",
        f"- ERG nodes: {len(stage3.get('V', [])) if 'V' in stage3 else len((stage3.get('erg', {}) or {}).get('V', []))}",
        f"- Need protected entities: {len(stage3.get('need_protected_entities', []))}",
        f"- ReBAC pairs: {len(stage3.get('rebac_pairs', []))}",
        f"- Endpoints: {summary.get('endpoints', 0)}",
        f"- Vulnerable endpoints: {summary.get('vulnerable_endpoints', 0)}",
        f"- Vulnerable endpoint-resource pairs: {summary.get('vulnerable_endpoint_resource_pairs', 0)}",
        f"- Reviewer status: {summary.get('review_status', 'not_requested')}",
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("- No MRBPC findings.")
    else:
        for finding in findings:
            lines.append(f"### {finding.get('endpoint', 'unknown')}")
            lines.append("")
            need_resources = finding.get("NeedCheckResources", finding.get("resources", []))
            missing_resources = finding.get("MissingResources", [])
            lines.append(f"- NeedCheckResources ({len(need_resources)}): {', '.join(need_resources) or 'none'}")
            lines.append(f"- MissingResources ({len(missing_resources)}): {', '.join(missing_resources) or 'none'}")
            lines.append(f"- ExpectedExpr: `{finding.get('ExpectedExpr', '')}`")
            lines.append(f"- MissingChecksCount: {len(finding.get('MissingChecks', []))}")
            lines.append(f"- ImplementedChecksCount: {len(finding.get('ImplementedChecks', []))}")
            lines.append("")
    return "\n".join(lines) + "\n"


def render_erg_html(erg: Dict[str, object]) -> str:
    graph = erg.get("erg", erg)
    payload = json.dumps(graph, ensure_ascii=False, indent=2)
    return f"""<!doctype html>
<html lang=\"en\">
<head>
  <meta charset=\"utf-8\">
  <title>MRBPC ERG</title>
  <style>
    body {{ font-family: Menlo, Monaco, monospace; background: #0f172a; color: #e2e8f0; margin: 0; }}
    main {{ max-width: 1100px; margin: 0 auto; padding: 24px; }}
    h1 {{ margin-top: 0; }}
    pre {{ white-space: pre-wrap; word-break: break-word; background: #111827; padding: 16px; border-radius: 12px; }}
  </style>
</head>
<body>
  <main>
    <h1>MRBPC ERG</h1>
    <p>Minimal HTML view for the generated ERG.</p>
    <pre>{payload}</pre>
  </main>
</body>
</html>
"""

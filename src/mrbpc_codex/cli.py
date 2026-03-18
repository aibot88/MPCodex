from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

from .cei import build_cei
from .checks import detect_mrbpc, discover_crbp_rbp
from .erg import build_erg
from .java_flow import analyze_java_sources
from .models import CEIItem, ERGEdge, ERGGraph, NeedProtectedEntity, RBPItem, ReBACPair
from .reporting import read_json, render_erg_html, render_report, sanitize_stage4_for_release, write_json, write_markdown
from .reviewer import ReviewerClient
from .source_scan import scan_codebase
from .sql_mybatis import parse_sql_files
from .state import STAGE_OUTPUTS, WorkflowState, load_state, save_state


WORKFLOWS = {"rbp-discovery", "cei-erg-build", "mrbpc-detect", "full-pipeline"}


def main() -> None:
    parser = argparse.ArgumentParser(description="MRBPC x Codex workflow runner")
    parser.add_argument("workflow", choices=sorted(WORKFLOWS))
    parser.add_argument("--codebase", required=True, help="Path to target codebase")
    parser.add_argument("--out-dir", required=True, help="Directory for workflow outputs")
    parser.add_argument("--focus-endpoint", default="", help="Optional endpoint substring filter")
    parser.add_argument("--reviewer", choices=["llm-chat", "none"], default="llm-chat")
    parser.add_argument("--erg-html", action="store_true", help="Also emit ERG.html")
    parser.add_argument(
        "--release-clean",
        action="store_true",
        help="Strip risk findings from generated MRBPC outputs for release publishing",
    )
    parser.add_argument("--max-empty-retries", type=int, default=2, help="Retries when key intermediate results are empty")
    args = parser.parse_args()

    codebase = str(Path(args.codebase).resolve())
    max_empty_retries = max(0, int(args.max_empty_retries))
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    reviewer = ReviewerClient(mode=args.reviewer)

    scan = scan_codebase(codebase)
    sql_statements = parse_sql_files(scan.xml_files)
    java_facts = analyze_java_sources(scan)

    if args.workflow == "rbp-discovery":
        stage1 = _run_stage1(java_facts, sql_statements, out_dir, None)
        stage1 = _retry_stage1_until_non_empty(
            stage1=stage1,
            codebase=codebase,
            out_dir=out_dir,
            state=None,
            max_empty_retries=max_empty_retries,
        )
        _log_key_intermediates(stage1=stage1)
        return

    if args.workflow == "cei-erg-build":
        java_facts, sql_statements, stage1, stage2, stage3, _ = _run_core_until_non_empty(
            codebase=codebase,
            out_dir=out_dir,
            reviewer=reviewer,
            state=None,
            emit_html=args.erg_html,
            max_empty_retries=max_empty_retries,
            first_java_facts=java_facts,
            first_sql_statements=sql_statements,
            load_first=False,
        )
        _log_key_intermediates(stage1=stage1, stage3=stage3)
        return

    if args.workflow == "mrbpc-detect":
        java_facts, sql_statements, stage1, stage2, stage3, _ = _run_core_until_non_empty(
            codebase=codebase,
            out_dir=out_dir,
            reviewer=reviewer,
            state=None,
            emit_html=args.erg_html,
            max_empty_retries=max_empty_retries,
            first_java_facts=java_facts,
            first_sql_statements=sql_statements,
            load_first=False,
        )
        rbps = _rbps_from_stage1(stage1)
        erg = _erg_from_stage3(stage3)
        stage4 = _run_stage4(
            java_facts,
            sql_statements,
            rbps,
            erg,
            _param_map(stage1),
            reviewer,
            out_dir,
            None,
            args.focus_endpoint,
            release_clean=args.release_clean,
        )
        _log_key_intermediates(stage1=stage1, stage3=stage3, stage4=stage4)
        _write_report(stage1, stage2, stage3, stage4, out_dir, args.erg_html)
        return

    state = load_state(str(out_dir))
    state.workflow = args.workflow
    state.codebase = codebase
    state.out_dir = str(out_dir)
    save_state(state)

    java_facts, sql_statements, stage1, stage2, stage3, core_refreshed = _run_core_until_non_empty(
        codebase=codebase,
        out_dir=out_dir,
        reviewer=reviewer,
        state=state,
        emit_html=args.erg_html,
        max_empty_retries=max_empty_retries,
        first_java_facts=java_facts,
        first_sql_statements=sql_statements,
        load_first=True,
    )
    rbps = _rbps_from_stage1(stage1)
    erg = _erg_from_stage3(stage3)
    if core_refreshed:
        stage4 = _run_stage4(
            java_facts,
            sql_statements,
            rbps,
            erg,
            _param_map(stage1),
            reviewer,
            out_dir,
            state,
            args.focus_endpoint,
            release_clean=args.release_clean,
        )
    else:
        stage4 = _load_or_run_stage4(
            java_facts,
            sql_statements,
            rbps,
            erg,
            _param_map(stage1),
            reviewer,
            out_dir,
            state,
            args.focus_endpoint,
            release_clean=args.release_clean,
        )
    _log_key_intermediates(stage1=stage1, stage3=stage3, stage4=stage4)
    _write_report(stage1, stage2, stage3, stage4, out_dir, args.erg_html)


def _run_stage1(java_facts, sql_statements, out_dir: Path, state: WorkflowState) -> Dict[str, object]:
    result = discover_crbp_rbp(java_facts, sql_statements)
    path = out_dir / STAGE_OUTPUTS["rbp-discovery"]
    write_json(str(path), result)
    if state is not None:
        state.mark_stage("rbp-discovery", "completed", str(path))
        save_state(state)
    return result


def _run_stage2(java_facts, sql_statements, reviewer: ReviewerClient, out_dir: Path, state: WorkflowState) -> Dict[str, object]:
    result = build_cei(java_facts, sql_statements, reviewer)
    path = out_dir / STAGE_OUTPUTS["cei"]
    write_json(str(path), result)
    if state is not None:
        state.mark_stage("cei", "completed", str(path))
        save_state(state)
    return result


def _run_stage3(
    cei_items: List[CEIItem],
    sql_statements,
    rbps: List[RBPItem],
    param_map: Dict[str, Set[str]],
    out_dir: Path,
    state: WorkflowState,
    emit_html: bool,
) -> Dict[str, object]:
    result = build_erg(cei_items, sql_statements, rbps, param_map)
    path = out_dir / STAGE_OUTPUTS["erg"]
    write_json(str(path), result["erg"])
    if emit_html:
        write_markdown(str(out_dir / "ERG.html"), render_erg_html(result["erg"]))
    if state is not None:
        state.mark_stage("erg", "completed", str(path))
        save_state(state)
    return result["erg"]


def _run_stage4(
    java_facts,
    sql_statements,
    rbps: List[RBPItem],
    erg: ERGGraph,
    param_map: Dict[str, Set[str]],
    reviewer: ReviewerClient,
    out_dir: Path,
    state: WorkflowState,
    focus_endpoint: str,
    release_clean: bool,
) -> Dict[str, object]:
    result = detect_mrbpc(java_facts, sql_statements, rbps, erg, param_map, reviewer, focus_endpoint or None)
    if release_clean:
        result = sanitize_stage4_for_release(result)
    path = out_dir / STAGE_OUTPUTS["mrbpc"]
    write_json(str(path), result)
    if state is not None:
        state.mark_stage("mrbpc", "completed", str(path))
        save_state(state)
    return result


def _load_or_run_stage1(java_facts, sql_statements, out_dir: Path, state: WorkflowState) -> Dict[str, object]:
    path = out_dir / STAGE_OUTPUTS["rbp-discovery"]
    if state.is_complete("rbp-discovery") and path.exists():
        return read_json(str(path))
    return _run_stage1(java_facts, sql_statements, out_dir, state)


def _load_or_run_stage2(java_facts, sql_statements, reviewer: ReviewerClient, out_dir: Path, state: WorkflowState) -> Dict[str, object]:
    path = out_dir / STAGE_OUTPUTS["cei"]
    if state.is_complete("cei") and path.exists():
        return read_json(str(path))
    return _run_stage2(java_facts, sql_statements, reviewer, out_dir, state)


def _load_or_run_stage3(
    cei_items: List[CEIItem],
    sql_statements,
    rbps: List[RBPItem],
    param_map: Dict[str, Set[str]],
    out_dir: Path,
    state: WorkflowState,
    emit_html: bool,
) -> Dict[str, object]:
    path = out_dir / STAGE_OUTPUTS["erg"]
    if state.is_complete("erg") and path.exists():
        result = read_json(str(path))
        if emit_html:
            write_markdown(str(out_dir / "ERG.html"), render_erg_html(result))
        return result
    return _run_stage3(cei_items, sql_statements, rbps, param_map, out_dir, state, emit_html)


def _load_or_run_stage4(
    java_facts,
    sql_statements,
    rbps: List[RBPItem],
    erg: ERGGraph,
    param_map: Dict[str, Set[str]],
    reviewer: ReviewerClient,
    out_dir: Path,
    state: WorkflowState,
    focus_endpoint: str,
    release_clean: bool,
) -> Dict[str, object]:
    path = out_dir / STAGE_OUTPUTS["mrbpc"]
    if state.is_complete("mrbpc") and path.exists():
        result = read_json(str(path))
        if release_clean:
            result = sanitize_stage4_for_release(result)
            write_json(str(path), result)
        return result
    return _run_stage4(java_facts, sql_statements, rbps, erg, param_map, reviewer, out_dir, state, focus_endpoint, release_clean)


def _write_report(stage1: Dict[str, object], stage2: Dict[str, object], stage3: Dict[str, object], stage4: Dict[str, object], out_dir: Path, emit_html: bool) -> None:
    report = render_report(stage1, stage2, stage3, stage4)
    write_markdown(str(out_dir / "MRBPC_REPORT.md"), report)
    if emit_html and not (out_dir / "ERG.html").exists():
        write_markdown(str(out_dir / "ERG.html"), render_erg_html(stage3))


def _rbps_from_stage1(stage1: Dict[str, object]) -> List[RBPItem]:
    rbps: List[RBPItem] = []
    for item in stage1.get("rbps", []):
        rbps.append(
            RBPItem(
                entity_id=item.get("entity_id", ""),
                principal_attr=item.get("principal_attr", ""),
                resource=item.get("resource", ""),
                resource_attr=item.get("resource_attr", ""),
                code_var_param=item.get("code.var/param", ""),
                relation_type=item.get("relation_type", "owner"),
                evidence=[],
            )
        )
    return rbps


def _cei_items_from_stage2(stage2: Dict[str, object]) -> List[CEIItem]:
    items: List[CEIItem] = []
    for item in stage2.get("cei", []):
        items.append(
            CEIItem(
                entity_id=item.get("entity_id", ""),
                table_column=item.get("table.column", ""),
                object_field=item.get("object.field", ""),
                code_var_param=item.get("code.var/param", ""),
                evidence=item.get("evidence", []) or [],
            )
        )
    return items


def _erg_from_stage3(stage3: Dict[str, object]) -> ERGGraph:
    explicit = [
        ERGEdge(src=item.get("from", ""), dst=item.get("to", ""), patterns=item.get("patterns", []) or [], coupling=item.get("coupling", ""), evidence=item.get("evidence", []) or [])
        for item in stage3.get("E_explicit", [])
    ]
    implicit = [
        ERGEdge(src=item.get("from", ""), dst=item.get("to", ""), patterns=item.get("patterns", []) or [], coupling=item.get("coupling", ""), evidence=item.get("evidence", []) or [])
        for item in stage3.get("E_implicit", [])
    ]
    protected_entities = [
        NeedProtectedEntity(
            protected_entity=item.get("protected_entity", ""),
            reachable_from=item.get("reachable_from", []) or [],
            principal_attrs=item.get("principal_attrs", []) or [],
            evidence=item.get("evidence", []) or [],
        )
        for item in stage3.get("need_protected_entities", [])
    ]
    rebac_pairs = [
        ReBACPair(
            check_id=item.get("check_id", ""),
            principal_attr=item.get("principal_attr", ""),
            protected_entity=item.get("protected_entity", ""),
            rbp_entity_id=item.get("rbp_entity_id", ""),
            rbp_resource=item.get("rbp_resource", ""),
            rbp_resource_attr=item.get("rbp_resource_attr", ""),
            relation_type=item.get("relation_type", "owner"),
            code_var_param=item.get("code.var/param", ""),
            path=item.get("path", []) or [],
            patterns=item.get("patterns", []) or [],
            evidence=item.get("evidence", []) or [],
        )
        for item in stage3.get("rebac_pairs", [])
    ]
    return ERGGraph(
        V=stage3.get("V", []) or [],
        E_explicit=explicit,
        E_implicit=implicit,
        Evidence=stage3.get("Evidence", {}) or {},
        expected_infer_scope=stage3.get("expected_infer_scope", {}) or {},
        need_protected_entities=protected_entities,
        rebac_pairs=rebac_pairs,
    )


def _param_map(stage1: Dict[str, object]) -> Dict[str, Set[str]]:
    return {key: set(values) for key, values in (stage1.get("param_to_property", {}) or {}).items()}


def _collect_inputs(codebase: str):
    scan = scan_codebase(codebase)
    sql_statements = parse_sql_files(scan.xml_files)
    java_facts = analyze_java_sources(scan)
    return java_facts, sql_statements


def _run_core_once(
    java_facts,
    sql_statements,
    reviewer: ReviewerClient,
    out_dir: Path,
    state: Optional[WorkflowState],
    emit_html: bool,
    load_mode: bool,
) -> tuple[Dict[str, object], Dict[str, object], Dict[str, object]]:
    if load_mode:
        stage1 = _load_or_run_stage1(java_facts, sql_statements, out_dir, state)
        rbps = _rbps_from_stage1(stage1)
        stage2 = _load_or_run_stage2(java_facts, sql_statements, reviewer, out_dir, state)
        cei_items = _cei_items_from_stage2(stage2)
        stage3 = _load_or_run_stage3(cei_items, sql_statements, rbps, _param_map(stage1), out_dir, state, emit_html=emit_html)
        return stage1, stage2, stage3
    stage1 = _run_stage1(java_facts, sql_statements, out_dir, state)
    rbps = _rbps_from_stage1(stage1)
    stage2 = _run_stage2(java_facts, sql_statements, reviewer, out_dir, state)
    cei_items = _cei_items_from_stage2(stage2)
    stage3 = _run_stage3(cei_items, sql_statements, rbps, _param_map(stage1), out_dir, state, emit_html=emit_html)
    return stage1, stage2, stage3


def _run_core_until_non_empty(
    codebase: str,
    out_dir: Path,
    reviewer: ReviewerClient,
    state: Optional[WorkflowState],
    emit_html: bool,
    max_empty_retries: int,
    first_java_facts,
    first_sql_statements,
    load_first: bool,
):
    java_facts = first_java_facts
    sql_statements = first_sql_statements
    stage1, stage2, stage3 = _run_core_once(
        java_facts=java_facts,
        sql_statements=sql_statements,
        reviewer=reviewer,
        out_dir=out_dir,
        state=state,
        emit_html=emit_html,
        load_mode=load_first,
    )
    missing = _missing_core_signals(stage1, stage3)
    retry = 0
    core_refreshed = False
    while missing and retry < max_empty_retries:
        retry += 1
        core_refreshed = True
        print("[RETRY][CORE] attempt={}/{} reasons={}".format(retry, max_empty_retries, ",".join(missing)))
        java_facts, sql_statements = _collect_inputs(codebase)
        stage1, stage2, stage3 = _run_core_once(
            java_facts=java_facts,
            sql_statements=sql_statements,
            reviewer=reviewer,
            out_dir=out_dir,
            state=state,
            emit_html=emit_html,
            load_mode=False,
        )
        missing = _missing_core_signals(stage1, stage3)
    if missing:
        print("[WARN][CORE] key intermediates still empty after retries: {}".format(",".join(missing)))
    return java_facts, sql_statements, stage1, stage2, stage3, core_refreshed


def _retry_stage1_until_non_empty(
    stage1: Dict[str, object],
    codebase: str,
    out_dir: Path,
    state: Optional[WorkflowState],
    max_empty_retries: int,
) -> Dict[str, object]:
    missing = _missing_stage1_signals(stage1)
    retry = 0
    while missing and retry < max_empty_retries:
        retry += 1
        print("[RETRY][S1] attempt={}/{} reasons={}".format(retry, max_empty_retries, ",".join(missing)))
        java_facts, sql_statements = _collect_inputs(codebase)
        stage1 = _run_stage1(java_facts, sql_statements, out_dir, state)
        missing = _missing_stage1_signals(stage1)
    if missing:
        print("[WARN][S1] key intermediates still empty after retries: {}".format(",".join(missing)))
    return stage1


def _missing_stage1_signals(stage1: Dict[str, object]) -> List[str]:
    reasons: List[str] = []
    rbps = (stage1.get("rbps", []) if isinstance(stage1, dict) else []) or []
    if not rbps:
        reasons.append("s1_rbp_empty")
    return reasons


def _missing_core_signals(stage1: Dict[str, object], stage3: Dict[str, object]) -> List[str]:
    reasons = _missing_stage1_signals(stage1)
    if not isinstance(stage3, dict):
        reasons.append("s3_missing")
        return reasons
    need_entities = stage3.get("need_protected_entities", []) or []
    rebac_pairs = stage3.get("rebac_pairs", []) or []
    if not need_entities:
        reasons.append("s3_need_protected_entity_empty")
    if not rebac_pairs:
        reasons.append("s3_rebac_pair_empty")
    return reasons


def _log_key_intermediates(
    stage1: Dict[str, object],
    stage3: Optional[Dict[str, object]] = None,
    stage4: Optional[Dict[str, object]] = None,
) -> None:
    rbps = stage1.get("rbps", []) if isinstance(stage1, dict) else []
    print("[DEBUG][S1_RBP] count={}".format(len(rbps)))
    if rbps:
        print("[DEBUG][S1_RBP] sample={}".format(json.dumps(rbps[:5], ensure_ascii=False)))

    if isinstance(stage3, dict):
        need_entities = stage3.get("need_protected_entities", []) or []
        rebac_pairs = stage3.get("rebac_pairs", []) or []
        print("[DEBUG][S3_NEED_PROTECTED_ENTITY] count={}".format(len(need_entities)))
        if need_entities:
            print("[DEBUG][S3_NEED_PROTECTED_ENTITY] sample={}".format(json.dumps(need_entities[:5], ensure_ascii=False)))
        print("[DEBUG][S3_REBAC_PAIR] count={}".format(len(rebac_pairs)))
        if rebac_pairs:
            print("[DEBUG][S3_REBAC_PAIR] sample={}".format(json.dumps(rebac_pairs[:8], ensure_ascii=False)))

    if isinstance(stage4, dict):
        findings = stage4.get("findings", []) or []
        endpoints = stage4.get("endpoints", []) or []
        print("[DEBUG][S4_DETECTION] endpoints={} findings={}".format(len(endpoints), len(findings)))
        if findings:
            compact = [
                {
                    "endpoint": item.get("endpoint", ""),
                    "NeedCheckResources": item.get("NeedCheckResources", item.get("resources", [])),
                    "MissingResources": item.get("MissingResources", []),
                    "ExpectedExpr": item.get("ExpectedExpr", ""),
                    "MissingChecks": item.get("MissingChecks", []),
                    "ImplementedChecks": item.get("ImplementedChecks", []),
                }
                for item in findings[:5]
            ]
            print("[DEBUG][S4_DETECTION] finding_sample={}".format(json.dumps(compact, ensure_ascii=False)))


if __name__ == "__main__":
    main()

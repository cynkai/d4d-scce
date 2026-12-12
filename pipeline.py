#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
파이프라인 v2 — 전체 오케스트레이션 (고도화판).

  load -> match -> score -> [MITRE / IOC / confidence / provenance / timeline]
       -> correlate(campaigns + graph) -> report.json (+ web 오프라인 폴백)

사용:
  python pipeline.py                       # mock(합성) 데이터
  python pipeline.py --init-demo           # 저장된 보고서와 스냅샷이 모두 없을 때만 생성
  python pipeline.py --source partner       # StealthMole (.env 의 키로 인증, CLI 인자로 키를 받지 않음)

산출:
  data/report.json         API/대시보드가 소비하는 최종 결과
  web/report_data.js       오프라인 폴백 (index.html 을 그냥 열어도 동작)
"""

import argparse
from collections.abc import Iterator
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import shutil
import sqlite3
from statistics import median
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from adapters import PartnerDataError, get_adapter     # noqa: E402
from report_dates import REPORT_DATE, observed_by      # noqa: E402
from matcher import (attribute_leaks, attribute_stealers, build_domain_index,  # noqa: E402
                     detect_lookalikes, group_by_vendor, link_identities, vendor_scopes)
from scoring import score_vendor, classify  # noqa: E402
from recommender import build_advisory                 # noqa: E402
import mitre, ioc, correlation, enrich, replay, siem, forecast, evaluation  # noqa: E402


_SNAPSHOT_PREFIX = "window.__REPORT__ = "


class DemoRefreshConflict(Exception):
    """A saved output must be preserved because its source is not confirmed as mock."""


class DemoRefreshUnavailable(Exception):
    """The saved outputs could not be read or refreshed."""


@contextmanager
def _report_write_lock(data_dir: Path) -> Iterator[None]:
    data_dir.mkdir(parents=True, exist_ok=True)
    # All servers and CLI writers share this file. Closing releases the transaction lock.
    with closing(sqlite3.connect(data_dir / ".report.lock")) as lock:
        lock.execute("BEGIN IMMEDIATE")
        yield


def _require_mock_source(contents: str, path: Path) -> None:
    match json.loads(contents):
        case {"meta": {"source": "mock"}}:
            return
    raise DemoRefreshConflict(f"{path.name}의 출처가 합성 데모(mock)로 확인되지 않아 보존했습니다.")


def _check_demo_outputs(report_path: Path, snapshot_path: Path) -> None:
    try:
        contents = report_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        if report_path.is_symlink():
            raise
        if os.path.lexists(snapshot_path):
            raise DemoRefreshConflict("report.json이 없어 기존 오프라인 스냅샷을 보존했습니다.") from None
        return
    _require_mock_source(contents, report_path)
    try:
        script = snapshot_path.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        if snapshot_path.is_symlink():
            raise
        return
    if not (script.startswith(_SNAPSHOT_PREFIX) and script.endswith(";")):
        raise DemoRefreshUnavailable("오프라인 스냅샷의 형식을 확인할 수 없습니다.")
    _require_mock_source(script[len(_SNAPSHOT_PREFIX):-1], snapshot_path)


def initialize_demo(data_dir: Path, web_dir: Path) -> bool:
    """Create the demo on first launch. Either saved file is enough to skip initialization."""
    def has_saved_output() -> bool:
        return os.path.lexists(data_dir / "report.json") or os.path.lexists(web_dir / "report_data.js")

    if has_saved_output():
        return False
    with _report_write_lock(data_dir):
        # Another report writer may have finished while the launcher waited.
        if has_saved_output():
            return False
        _publish_report_files(run("mock", write=False), data_dir, web_dir)
    return True


def refresh_demo(data_dir: Path, web_dir: Path) -> None:
    """Publish the bundled demo only if it can safely replace the saved outputs."""
    try:
        with _report_write_lock(data_dir):
            _check_demo_outputs(data_dir / "report.json", web_dir / "report_data.js")
            _publish_report_files(run("mock", write=False), data_dir, web_dir)
    except (OSError, ValueError, RecursionError, sqlite3.Error) as error:
        raise DemoRefreshUnavailable("보고서 파일을 읽거나 갱신할 수 없습니다.") from error


def _write_report_files(report, data_dir, web_dir):
    with _report_write_lock(data_dir):
        _publish_report_files(report, data_dir, web_dir)


def _publish_report_files(report, data_dir, web_dir):
    web_dir.mkdir(parents=True, exist_ok=True)
    with (
        TemporaryDirectory(dir=data_dir, prefix=".report-") as data_stage,
        TemporaryDirectory(dir=web_dir, prefix=".report-") as web_stage,
    ):
        report_path = data_dir / "report.json"
        snapshot_path = web_dir / "report_data.js"
        staged_report = Path(data_stage) / report_path.name
        staged_snapshot = Path(web_stage) / snapshot_path.name
        staged_report.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        staged_snapshot.write_text(
            _SNAPSHOT_PREFIX + json.dumps(report, ensure_ascii=False) + ";", encoding="utf-8"
        )
        previous_snapshot = Path(web_stage) / "previous.js"
        try:
            shutil.copy2(snapshot_path, previous_snapshot)
        except FileNotFoundError:
            pass
        for staged, destination in ((staged_report, report_path), (staged_snapshot, snapshot_path)):
            try:
                shutil.copymode(destination, staged)
            except FileNotFoundError:
                pass
        staged_snapshot.replace(snapshot_path)
        try:
            staged_report.replace(report_path)
        except OSError:
            if previous_snapshot.exists():
                previous_snapshot.replace(snapshot_path)
            else:
                snapshot_path.unlink()
            raise


def _pct(ev, section, key):
    value = (ev or {}).get(section, {}).get(key)
    return None if value is None else round(value * 100)


def _ko_cat(cat):
    return {
        "vpn": "VPN 원격접속",
        "sso": "SSO 통합인증",
        "admin_panel": "ERP/관리자 콘솔",
        "cloud_console": "클라우드 콘솔",
        "code_repo": "코드저장소",
        "webmail": "웹메일",
        "saas": "SaaS",
        "generic": "일반 포털",
    }.get(cat, cat)


def _build_evidence_ledger(row):
    """심사위원이 점수/판정을 납득할 수 있게 하는 설명가능성 장부."""
    bd = row["breakdown"]
    incs = row.get("active_incidents", [])
    cats = sorted({c for inc in incs for c in inc.get("high_categories", [])})
    lead = incs[0] if incs else None
    ledger = []
    if lead:
        ledger.append({
            "kind": "active_compromise",
            "title": "최근 스틸러 감염 + HIGH 크리덴셜",
            "score_effect": f"+{bd['active_compromise']}",
            "why": f"{lead['infection_date']} {lead['machine_id']}에서 {lead['stealer_family']} 감염 및 {', '.join(_ko_cat(c) for c in cats)} 노출",
            "evidence": [lead["log_id"], lead["machine_id"], lead["stealer_family"]],
            "confidence": "high",
        })
    if bd.get("stealer_infections", 0) > 0:
        ledger.append({
            "kind": "stealer_telemetry",
            "title": "감염 단말 관측",
            "score_effect": f"+{bd['stealer_infections']}",
            "why": f"협력사 도메인에 귀속된 감염기기 {row['counts']['infected_machines']}대 관측",
            "evidence": [f"infected_machines={row['counts']['infected_machines']}"],
            "confidence": "medium",
        })
    if bd.get("leaked_credentials", 0) > 0:
        top_sources = [p["source"] for p in row.get("provenance", [])[:3]]
        ledger.append({
            "kind": "credential_leak",
            "title": "기존 유출 자격증명 누적",
            "score_effect": f"+{bd['leaked_credentials']}",
            "why": f"협력사 도메인 계정 {row['counts']['leaked_records']}건이 다중 출처에서 관측",
            "evidence": top_sources,
            "confidence": "medium",
        })
    ledger.append({
        "kind": "mission_impact",
        "title": "임무 영향 승수",
        "score_effect": f"×{bd['mission_multiplier']}",
        "why": f"{row['tier']}차 협력사 · 공급품목: {row['criticality']}",
        "evidence": ["tier", "criticality"],
        "confidence": "policy",
    })
    return ledger


def _build_attack_path(row):
    cats = sorted({c for inc in row.get("active_incidents", []) for c in inc.get("high_categories", [])})
    steps = [{"stage": "Infostealer infection", "label": "스틸러 감염", "status": "observed"}]
    if "vpn" in cats:
        steps.append({"stage": "VPN credential", "label": "VPN 원격접속", "status": "exposed"})
    if "sso" in cats:
        steps.append({"stage": "SSO identity", "label": "SSO 세션/계정", "status": "exposed"})
    if "cloud_console" in cats:
        steps.append({"stage": "Cloud console", "label": "클라우드 콘솔", "status": "exposed"})
    if "admin_panel" in cats:
        steps.append({"stage": "Admin/ERP", "label": "관리자/ERP", "status": "exposed"})
    if "code_repo" in cats:
        steps.append({"stage": "Code repository", "label": "코드저장소", "status": "exposed"})
    steps.append({"stage": "Supply-chain risk", "label": "공급망 2차 침투", "status": "risk"})
    return steps


def _build_response_impact(row):
    """조치 전/후 잔여위험을 정량화한 데모용 대응 효과 모델."""
    pre = float(row["risk_score"])
    cats = sorted({c for inc in row.get("active_incidents", []) for c in inc.get("high_categories", [])})
    actions = []
    def add(name, reduction, blocks):
        actions.append({"action": name, "risk_reduction": reduction, "blocks": blocks})
    if row.get("active_incidents"):
        add("감염 단말 격리 및 포렌식 확보", 18, ["stealer persistence", "local credential replay"])
    if cats:
        reset_reduction = min(30, 7 * len(cats))
        add("노출 계정 비밀번호 초기화 + 세션 강제 만료", reset_reduction, [_ko_cat(c) for c in cats])
    c2s = row.get("iocs", {}).get("c2_hosts", [])
    if c2s:
        add("C2 차단 및 프록시/EDR 헌팅", 10, c2s[:3])
    if row.get("counts", {}).get("leaked_records", 0):
        add("협력사/원청 동시 통보 및 전수 모니터링", 8, ["credential reuse", "partner spread"])
    add("MFA 강제 적용 및 30일 소급 로그인 감사", 6, ["valid-account abuse"])
    total = min(max(pre - 12, 0), sum(a["risk_reduction"] for a in actions))
    residual = round(pre - total, 1)
    return {
        "pre_risk": round(pre, 1),
        "residual_risk": residual,
        "risk_reduction": round(pre - residual, 1),
        "risk_reduction_pct": round(((pre - residual) / pre) * 100) if pre else None,
        "actions": actions,
        "blocked_paths": sorted({b for a in actions for b in a["blocks"]})[:8],
        "remaining_risk": [
            "이미 사용된 세션/토큰의 소급 조사 필요",
            "협력사 외부 SaaS 계정 재사용 가능성",
            "동일 캠페인의 미관측 협력사 확산 가능성",
        ],
    }


def _load_truth(source, base_dir=None):
    """합성 데이터의 정답셋. 분석 단계가 아니라 평가 단계에서만 읽는다."""
    if source != "mock":
        return None
    directory = Path(base_dir) if base_dir is not None else Path(__file__).parent / "data" / "synthetic"
    try:
        return json.loads((directory / "ground_truth.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


def _build_evaluation(campaigns, replay_data, stealers, truth):
    """
    정답셋(ground_truth.json) 기준 검증. 탐지기는 정답 라벨을 보지 않는다.
    - 캠페인: 구성 로그 Jaccard ≥ 0.5 로 탐지↔정답 짝짓기 → precision/recall.
    - 활성 침해: '우리 규칙(최근30일+HIGH)' vs '나이브(회사 감염이면 활성)'를 각각 정답과 대조.
    단일 시나리오 결과일 뿐이다. 여러 무작위 시나리오에서의 분포는
    scripts/robustness_eval.py → docs/EVALUATION.md 에 있다.
    """
    if truth is None:
        return None
    camp = evaluation.match_campaigns(campaigns, truth["campaigns"])
    ours, naive, decoy_total = evaluation.evaluate_active(stealers, truth["active_log_ids"])
    fp_reduction = naive["fp"] - ours["fp"]
    fp_reduction_pct = 100 * fp_reduction / naive["fp"] if naive["fp"] else None

    return {
        "title": "Ground-Truth Evaluation (single synthetic scenario)",
        "campaign_detection": camp,
        "active_compromise_detection": {
            "evaluated_logs": len(stealers),
            "ground_truth": ours["tp"] + ours["fn"],
            "detected": ours["tp"] + ours["fp"],
            "true_positive": ours["tp"],
            "false_positive": ours["fp"],
            "false_negative": ours["fn"],
            "true_negative": ours["tn"],
            "precision": ours["precision"],
            "recall": ours["recall"],
            "f1": ours["f1"],
            # 나이브 베이스라인 대조 (핵심: 우리 규칙이 오탐을 얼마나 거르는가)
            "naive_baseline": {
                "rule": "회사 도메인 감염이면 활성으로 간주",
                "precision": naive["precision"],
                "recall": naive["recall"],
                "false_positive": naive["fp"],
            },
            "decoy_cases": decoy_total,
            "false_positive_reduction": fp_reduction,
            "false_positive_reduction_pct": fp_reduction_pct,
        },
        "lead_time": {
            "primary_lead_days": replay_data.get("lead_days"),
            "early_warning_day": replay_data.get("early_warning_day"),
            "hero_peak_day": replay_data.get("hero_peak_day"),
        },
        "notes": [
            "모든 회사명·도메인·행위자·C2는 합성/가공 데이터(예약 도메인·문서용 IP)",
            "정답셋은 생성기가 따로 기록한 ground_truth.json — 분석 엔진은 읽지 않는다",
            f"캠페인: 탐지 {camp['detected']}건 중 정답과 일치 {camp['true_positive']}건 "
            f"(정답 {camp['ground_truth']}건, 구성 로그 Jaccard ≥ {evaluation.MATCH_JACCARD})",
            f"활성 침해 오탐은 기준 규칙 {naive['fp']}건, SCCE {ours['fp']}건",
            "이 수치는 데모 시나리오 1개 기준이며, 정답이 설계된 합성 데이터라 실데이터보다 높게 나오기 쉽다",
        ],
    }


def _build_rank_analytics(ranked):
    """전체 협력사의 위험점수를 기준으로 순위, 위험 비중, 중앙값과의 차이를 계산한다."""
    if not ranked:
        return {"median_score": None, "total_portfolio_risk": 0.0}
    n = len(ranked)
    scores = [r["risk_score"] for r in ranked]
    total = sum(scores)
    median_score = median(scores)

    def _trajectory(row):
        incs = row.get("active_incidents", [])
        if incs:
            youngest = min(i["age_days"] for i in incs)
            if youngest <= 7:
                return {"state": "accelerating", "label": "가속 (7일내 활성 침해)"}
            if youngest <= 30:
                return {"state": "active", "label": "활성 (30일내 침해)"}
        if row["counts"]["leaked_records"] > 0 or row["counts"]["infected_machines"] > 0:
            return {"state": "smoldering", "label": "잠복 (정적 노출 누적)"}
        return {"state": "quiet", "label": "관측중"}

    for i, row in enumerate(ranked):
        rank = i + 1
        row["rank_analytics"] = {
            "rank": rank,
            "of": n,
            "percentile": round((n - i) / n * 100),
            "portfolio_share_pct": round(row["risk_score"] / total * 100, 1) if total else None,
            "vs_median": round(row["risk_score"] - median_score, 2),
            "trajectory": _trajectory(row),
        }
    return {"median_score": round(median_score, 2), "total_portfolio_risk": round(total, 1)}


def run(source="mock", write=True, **kw):
    if source == "partner":
        kw["as_of"] = REPORT_DATE  # 동일 단말의 여러 관측이 하나로 합쳐지기 전에도 적용
    adapter = get_adapter(source, **kw)
    vendors = adapter.load_vendors()
    leaks = [row for row in adapter.load_leaks() if observed_by(row["first_seen"])]
    all_stealers = adapter.load_stealers()
    stealers = [log for log in all_stealers if observed_by(log["infection_date"])]

    idx = build_domain_index(vendors)
    leaks = attribute_leaks(leaks, idx)
    stealers = attribute_stealers(stealers, idx)
    leaks_by_v = group_by_vendor(leaks)
    stealers_by_v = group_by_vendor(scope for log in stealers for scope in vendor_scopes(log))
    lookalikes = detect_lookalikes(leaks, stealers, idx)
    cross_vendor_links = link_identities(leaks_by_v, stealers_by_v, vendors)

    ranked = []
    for v in vendors:
        vl = leaks_by_v.get(v["vendor_id"], [])
        vs = stealers_by_v.get(v["vendor_id"], [])
        row = score_vendor(v, vl, vs)
        row["status"] = classify(row)
        row["mitre"] = mitre.map_vendor(row)
        row["iocs"] = ioc.vendor_iocs(vs)
        row["confidence"] = enrich.confidence(row, vl, vs)
        row["provenance"] = enrich.provenance(vl, vs)
        row["timeline"] = enrich.timeline(vl, vs)
        ranked.append(row)
    ranked.sort(key=lambda r: r["risk_score"], reverse=True)

    advisories = [build_advisory(r) for r in ranked
                  if r["counts"]["active_incidents"] > 0]

    campaigns = correlation.detect_campaigns(stealers, vendors)
    graph = correlation.build_graph(vendors, ranked, campaigns)
    global_iocs = ioc.extract(stealers)
    mitre_summary = mitre.summarize(ranked)
    replay_data = replay.build_replay(vendors, leaks, stealers, campaigns=campaigns)
    siem_data = siem.build_siem(vendors, leaks, stealers, campaigns)
    for row in ranked:
        row["evidence_ledger"] = _build_evidence_ledger(row)
        row["attack_path"] = _build_attack_path(row)
        row["response_impact"] = _build_response_impact(row)
    truth = _load_truth(source, kw.get("base_dir"))
    if truth is not None and len(stealers) != len(all_stealers):
        truth["campaigns"] = evaluation.observed_campaign_truth(truth["campaigns"], stealers, all_stealers)
    eval_report = _build_evaluation(campaigns, replay_data, stealers, truth)
    portfolio = _build_rank_analytics(ranked)
    spread_forecast = forecast.predict_next_targets(
        vendors, ranked, campaigns, leaks_by_v, stealers_by_v,
        cross_vendor_links, lookalikes)

    # KPI
    # - total_observed_credentials: 합성/파트너 피드에서 관측된 전체 유출 레코드
    # - exposed_credentials: 협력사 도메인에 매칭되어 실제 조치 대상이 된 유출 레코드
    # - early_warning_lead_days: 발표 핵심 지표. replay 엔진의 '동일 캠페인 조기탐지일 → crown-jewel 침해일' 리드타임과 일치시킨다.
    active_total = sum(r["counts"]["active_incidents"] for r in ranked)
    matched_exposed = sum(r["counts"]["leaked_records"] for r in ranked)
    total_observed = len(leaks)
    lead = replay_data.get("lead_days")
    timing_summary = (
        f"{replay_data['early_warning_day']} 캠페인 탐지 요건 충족 · "
        f"{replay_data['hero_peak_day']} {replay.CROWN_JEWEL} 침해 관측"
        if lead is not None else "핵심 협력사 침해와 캠페인 탐지 시점을 비교할 자료 없음"
    )

    report = {
        "meta": {
            "title": "방산 공급망 자격증명 노출 조기경보",
            "problem": "D4D T2 #12",
            "generated_today": REPORT_DATE.isoformat(),
            "source": source,
            "demo_claim": timing_summary,
            "data_scope": "파트너 관측 데이터" if source == "partner" else "합성/가공 데이터 기반 오프라인 재현 데모",
            "demo_flow": ["개요", "SIEM", "인시던트 대응", "조사", "보고서·탐지룰"],
            "decision_rule": "최근 30일 스틸러 감염 + HIGH 크리덴셜(VPN/SSO/Admin/Cloud/Repo) + 다중 협력사 동일 C2/스틸러 상관",
        },
        "kpis": {
            "vendor_count": len(vendors),
            "critical_count": sum(1 for r in ranked if r["status"].startswith("CRITICAL")),
            "active_compromises": active_total,
            "exposed_credentials": matched_exposed,
            "matched_exposed_credentials": matched_exposed,
            "total_observed_credentials": total_observed,
            "campaigns_detected": len(campaigns),
            "top_risk_score": ranked[0]["risk_score"] if ranked else 0,
            "early_warning_lead_days": lead,
            "campaign_recall_pct": _pct(eval_report, "campaign_detection", "recall"),
            "campaign_precision_pct": _pct(eval_report, "campaign_detection", "precision"),
            "active_precision_pct": _pct(eval_report, "active_compromise_detection", "precision"),
            "top_residual_risk": ranked[0]["response_impact"]["residual_risk"] if ranked else None,
        },
        "ranked_vendors": ranked,
        "portfolio": portfolio,
        "advisories": advisories,
        "campaigns": campaigns,
        "forecast": spread_forecast,
        "lookalike_domains": lookalikes,
        "cross_vendor_links": cross_vendor_links,
        "graph": graph,
        "iocs": global_iocs,
        "mitre_summary": mitre_summary,
        "replay": replay_data,
        "siem": siem_data,
        "evaluation": eval_report,
    }

    # 산출물 쓰기
    if write:
        root = Path(__file__).parent
        _write_report_files(report, root / "data", root / "web")
        _print_summary(report, ranked, campaigns)
    return report


def _print_summary(report, ranked, campaigns):
    k = report["kpis"]
    print(f"\n[KPI] 협력사 {k['vendor_count']} · CRITICAL {k['critical_count']} · "
          f"활성침해 {k['active_compromises']} · "
          f"매칭유출 {k['matched_exposed_credentials']}/{k['total_observed_credentials']} · "
          f"캠페인 {k['campaigns_detected']} · "
          f"조기경보 {k.get('early_warning_lead_days')}일")
    print(f"\n{'순위':<4}{'업체':<16}{'점수':>7}  {'상태':<16}{'신뢰도':>6}  MITRE")
    print("-" * 72)
    for i, r in enumerate(ranked[:6], 1):
        tids = ",".join(t["technique_id"] for t in r["mitre"][:3]) or "-"
        print(f"{i:<4}{r['name']:<15}{r['risk_score']:>7.1f}  {r['status']:<16}"
              f"{r['confidence']['score']:>6.2f}  {tids}")
    print(f"\n[캠페인] {len(campaigns)}건")
    for c in campaigns:
        print(f"  - {c['campaign_id']} · {c['stealer_family']} · "
              f"{c['affected_count']}개 협력사 · conf {c['confidence']} · {c['note']}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--source", default="mock", choices=["mock", "partner"])
    mode.add_argument("--init-demo", action="store_true", help="저장된 보고서와 스냅샷이 모두 없을 때만 합성 보고서를 생성합니다.")
    args = ap.parse_args()
    if args.init_demo:
        root = Path(__file__).parent
        try:
            created = initialize_demo(root / "data", root / "web")
        except (OSError, ValueError, sqlite3.Error) as error:
            ap.exit(1, f"합성 보고서를 초기화할 수 없습니다 ({error}).\n")
        print("합성 보고서와 오프라인 스냅샷을 생성했습니다." if created else "저장된 보고서 또는 스냅샷이 있어 초기화를 건너뜁니다.")
    else:
        try:
            run(args.source)
        except PartnerDataError as error:
            ap.exit(1, f"{error} 보고서를 갱신하지 않았습니다.\n")

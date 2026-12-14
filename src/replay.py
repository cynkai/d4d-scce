#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
조기경보 리플레이 엔진 v2 — 일자별 as-of 스냅샷.

핵심 서사(정직하게):
  히어로(태성회로 = crown-jewel)를 실제로 뚫은 '그 캠페인'을 특정하고,
  그 캠페인이 ≥2개 협력사에서 탐지 가능해진 첫날(=조기경보일)이
  crown-jewel 정점 침해보다 며칠 앞서는지 = 조기경보 '리드타임'.

즉 배경 노이즈가 아니라 '우리를 뚫은 그 작전'을 언제 먼저 봤는가.
"""

from datetime import timedelta

from correlation import detect_campaigns
from matcher import vendor_scopes
from report_dates import REPORT_DATE as TODAY, parse_day
from scoring import ACTIVE_WINDOW_DAYS, HIGH_CATEGORIES

CROWN_JEWEL = "태성회로"


def build_replay(vendors, leaks, stealers, days=32, *, campaigns=None):
    """기준일에 탐지된 캠페인 중 핵심 협력사를 포함한 최상위 묶음을 재생한다."""
    vname = {v["vendor_id"]: v["name"] for v in vendors}
    cj_id = next((vid for vid, name in vname.items() if name == CROWN_JEWEL), None)
    if campaigns is None:
        campaigns = detect_campaigns(stealers, vendors, as_of=TODAY)
    primary = next((c for c in campaigns if any(v["vendor_id"] == cj_id for v in c["affected_vendors"])), None)
    member_ids = set(primary["log_ids"]) if primary else set()
    prim_logs = [log for log in stealers if log.get("log_id") in member_ids]
    ew_day = primary["detected_on"] if primary else None
    hero_peak = min((log["infection_date"] for log in prim_logs if log["vendor_id"] == cj_id), default=None)

    scoped_observations = []
    for log in stealers:
        day = parse_day(log["infection_date"])
        for scoped in vendor_scopes(log):
            high = sorted({c["category"] for c in scoped.get("credentials", [])
                           if c["category"] in HIGH_CATEGORIES})
            scoped_observations.append((day, scoped, high))

    start = TODAY - timedelta(days=days)
    snaps = []

    for i in range(days + 1):
        d = start + timedelta(days=i)
        L = [x for x in leaks if parse_day(x["first_seen"]) <= d]
        machines = {x["machine_id"] for x in stealers if parse_day(x["infection_date"]) <= d}

        window_start = d - timedelta(days=ACTIVE_WINDOW_DAYS)
        active_count = sum(1 for day, _, high in scoped_observations
                           if high and window_start <= day <= d)

        # 주 캠페인 as-of 확산 (걸린 협력사 수)
        prim_vendors = {l["vendor_id"] for l in prim_logs if parse_day(l["infection_date"]) <= d}
        prim_count = len(prim_vendors)
        campaign_detected = prim_count >= 2

        # 위험 지수(리플레이 시각화용): 활성 + 주캠페인 확산이 주도, 배경은 소량
        risk = active_count * 45 + prim_count * 18 + len(machines) * 0.8
        if hero_peak == d.isoformat() or (campaign_detected and active_count >= 2):
            status = "critical"
        elif campaign_detected or active_count:
            status = "warning"
        elif machines:
            status = "elevated"
        else:
            status = "nominal"

        # 당일 이벤트(티커)
        events = []
        for day, log, high in scoped_observations:
            if day == d:
                events.append({
                    "kind": "stealer",
                    "label": f"{vname.get(log['vendor_id'], log['vendor_id'])} · {log['stealer_family']} 감염"
                             + (f" (HIGH: {', '.join(high)})" if high else ""),
                    "campaign": log.get("log_id") in member_ids,
                })
        leak_today = sum(1 for x in L if x["first_seen"] == d.isoformat() and x.get("vendor_id"))
        if leak_today:
            events.append({"kind": "leak", "label": f"협력사 자격증명 유출 {leak_today}건", "campaign": False})

        snaps.append({
            "date": d.isoformat(),
            "exposed_credentials": len(L),
            "infected_machines": len(machines),
            "active_compromises": active_count,
            "campaign_spread": prim_count,
            "campaign_detected": campaign_detected,
            "risk_index": round(risk, 1),
            "status": status,
            "events": events[:4],
        })

    lead = (parse_day(hero_peak) - parse_day(ew_day)).days if (ew_day and hero_peak) else None
    return {
        "snapshots": snaps,
        "early_warning_day": ew_day,
        "hero_peak_day": hero_peak,
        "lead_days": lead,
        "window_days": days,
        "primary_campaign": {k: primary[k] for k in ("campaign_id", "stealer_family", "c2_host")} if primary else None,
        "crown_jewel": CROWN_JEWEL,
    }

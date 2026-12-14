#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FastAPI 백엔드 — report API + 정적 대시보드 서빙.

엔드포인트:
  GET /                     대시보드 (web/index.html)
  GET /api/report           전체 리포트 JSON
  GET /api/vendor/{vid}     업체 드릴다운
  GET /api/advisory/{vid}   통보문
  POST /api/refresh         합성 데모 갱신 (저장된 파트너 보고서 보존)

이 서버는 인증이 없는 로컬 데모라 127.0.0.1에서만 연다. 그래서 모든 요청에 두 가지를 확인한다.
  - Host가 localhost·*.localhost·127.0.0.1·[::1]이 아니면 403 (DNS 리바인딩으로 다른 사이트가 응답을 읽는 것 차단)
  - GET·HEAD·OPTIONS가 아닌 요청이 다른 사이트에서 왔으면 403 (Sec-Fetch-Site가 cross-site·same-site이거나,
    Origin이 Host와 다를 때. 방문한 웹페이지가 브라우저를 통해 /api/refresh를 대신 부르는 것 차단)

실행:
  uvicorn api.server:app --reload   (프로젝트 루트에서)
  또는  ./run.sh
"""

import asyncio
from dataclasses import dataclass
from datetime import date
import errno
from hashlib import sha256
import json
import logging
import math
import os
from pathlib import Path
import stat
import sys

from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.types import Scope

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data", "report.json")
WEB = os.path.join(ROOT, "web")

sys.path.insert(0, ROOT)

from src.report_incidents import InvalidIncidents, validate_incidents

app = FastAPI(title="SCCE — 방산 공급망 자격증명 노출 조기경보")
logger = logging.getLogger(__name__)


LOCAL_HOSTS = {"localhost", "127.0.0.1", "[::1]"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _hostname(host: str) -> str:
    """`127.0.0.1:8000` → `127.0.0.1`, `[::1]:8000` → `[::1]` (소문자)."""
    host = host.strip().lower()
    if host.startswith("["):
        return host[: host.find("]") + 1] if "]" in host else host
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def _is_local_host(host: str) -> bool:
    name = _hostname(host)
    return name in LOCAL_HOSTS or name.endswith(".localhost")


def _cross_site_write(request: Request) -> bool:
    if request.method in SAFE_METHODS:
        return False
    if request.headers.get("sec-fetch-site") in {"cross-site", "same-site"}:
        return True
    origin = request.headers.get("origin")
    if origin is None:
        return False  # curl 같은 로컬 도구는 Origin을 보내지 않는다
    parts = urlsplit(origin)
    return parts.scheme not in {"http", "https"} or parts.netloc.lower() != request.headers.get("host", "").lower()


@app.middleware("http")
async def local_only(request: Request, call_next):
    if not _is_local_host(request.headers.get("host", "")):
        return JSONResponse({"detail": "이 서버는 localhost에서만 접속할 수 있습니다."}, status_code=403)
    if _cross_site_write(request):
        return JSONResponse({"detail": "다른 사이트에서 보낸 변경 요청은 받지 않습니다."}, status_code=403)
    return await call_next(request)


class InvalidReport(ValueError):
    """The stored report cannot be displayed or queried consistently."""


@dataclass(frozen=True, slots=True)
class SavedReport:
    content: dict
    vendors: dict[str, dict]
    advisories: dict[str, dict]


def _finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise InvalidReport("보고서에 유한하지 않은 수치가 있습니다.")
    return value


def _has_text(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _index_by_id(rows, field: str) -> dict[str, dict]:
    if not isinstance(rows, list):
        raise InvalidReport(f"{field} 목록 형식이 잘못되었습니다.")
    index = {}
    for row in rows:
        key = row.get(field) if isinstance(row, dict) else None
        if not _has_text(key) or key in index:
            raise InvalidReport(f"목록의 {field} 값이 누락되거나 중복되었습니다.")
        index[key] = row
    return index


def _validate_campaigns(rows, vendors: dict[str, dict]) -> None:
    for campaign in _index_by_id(rows, "campaign_id").values():
        affected = _index_by_id(campaign.get("affected_vendors"), "vendor_id")
        if any(vid not in vendors or not _has_text(row.get("name")) for vid, row in affected.items()):
            raise InvalidReport("캠페인의 협력사 ID 또는 이름이 잘못되었습니다.")
        count = campaign.get("affected_count", len(affected))
        if type(count) not in (int, float) or count != len(affected):
            raise InvalidReport("캠페인의 협력사 수가 목록과 다릅니다.")


def _validate_graph(graph) -> None:
    if not isinstance(graph, dict) or not isinstance(graph.get("edges"), list):
        raise InvalidReport("관계 그래프 형식이 잘못되었습니다.")
    nodes = _index_by_id(graph.get("nodes"), "id")
    for node in nodes.values():
        kind = node.get("type")
        if kind not in ("actor", "campaign", "c2", "vendor") or not _has_text(node.get("label")):
            raise InvalidReport("관계 그래프의 노드 유형 또는 이름이 잘못되었습니다.")
        if kind == "vendor" and node.get("status") is not None and not isinstance(node["status"], str):
            raise InvalidReport("관계 그래프의 협력사 상태가 잘못되었습니다.")
    for edge in graph["edges"]:
        if not isinstance(edge, dict) or not all(
            isinstance(edge.get(end), str) and edge[end] in nodes for end in ("source", "target")
        ):
            raise InvalidReport("관계 그래프의 연결 대상이 잘못되었습니다.")


def _valid_vendor(row: dict) -> bool:
    match row:
        case {
            "name": str(name), "status": str(status), "breakdown": dict(), "counts": dict(),
            "risk_score": risk, "confidence": {"score": confidence},
        }:
            return bool(name.strip() and status.strip()) and all(
                type(score) in (int, float) and abs(score) <= sys.float_info.max
                for score in (risk, confidence)
            )
    return False


def _load() -> SavedReport:
    try:
        with open(DATA, encoding="utf-8") as f:
            report = json.load(f, parse_float=_finite_float, parse_constant=_finite_float)
        match report:
            case {
                "meta": {"source": str(source), "generated_today": str(day)},
                "kpis": dict(),
                "ranked_vendors": rows,
            } if source.strip() and date.fromisoformat(day).isoformat() == day:
                vendors = _index_by_id(rows, "vendor_id")
            case _:
                raise InvalidReport("보고서 출처, 기준일 또는 필수 목록을 확인할 수 없습니다.")
        advisories = _index_by_id(report.get("advisories", []), "vendor_id")
        if not all(_valid_vendor(row) for row in vendors.values()):
            raise InvalidReport("협력사 이름, 상태 또는 점수 정보가 잘못되었습니다.")
        validate_incidents(report)
        for vid, notice in advisories.items():
            if vid not in vendors or not _has_text(notice.get("title")) or not _has_text(notice.get("notice_draft")):
                raise InvalidReport("통보문의 협력사 ID, 제목 또는 본문이 잘못되었습니다.")
        _validate_campaigns(report.get("campaigns", []), vendors)
        if "graph" in report:
            _validate_graph(report["graph"])
        return SavedReport(report, vendors, advisories)
    except FileNotFoundError as error:
        raise HTTPException(503, "report.json이 없습니다. 해당 출처의 보고서 파일을 복원해 주세요.") from error
    except (OSError, ValueError, RecursionError) as error:
        reason = str(error) if isinstance(error, (InvalidReport, InvalidIncidents)) else type(error).__name__
        logger.warning("report.json 읽기 또는 구조 검증 실패 (%s)", reason)
        raise HTTPException(503, "report.json을 읽을 수 없습니다. 해당 출처의 정상 보고서 파일을 확인해 주세요.") from error


@app.get("/api/report")
def report():
    return _load().content


@app.get("/api/vendor/{vid}")
def vendor(vid: str):
    r = _load()
    if vid not in r.vendors:
        raise HTTPException(404, f"vendor {vid} 없음")
    return {**r.vendors[vid], "advisory": r.advisories.get(vid)}


@app.get("/api/advisory/{vid}")
def advisory(vid: str):
    advisories = _load().advisories
    if vid not in advisories:
        raise HTTPException(404, "해당 업체의 통보문이 없습니다.")
    return advisories[vid]


@app.post("/api/refresh")
def refresh():
    import pipeline
    try:
        pipeline.refresh_demo(Path(DATA).parent, Path(WEB))
    except pipeline.DemoRefreshConflict as error:
        raise HTTPException(409, str(error)) from error
    except pipeline.DemoRefreshUnavailable as error:
        logger.warning("합성 데모 갱신 실패", exc_info=True)
        raise HTTPException(503, str(error)) from error
    return JSONResponse({"status": "ok", "message": "파이프라인 재실행 완료"})


@app.get("/")
def index():
    return FileResponse(os.path.join(WEB, "index.html"))


class DashboardFiles(StaticFiles):
    def __init__(self, directory: str | Path, *, data_dir: Path):
        super().__init__(directory=directory)
        self.web_dir = Path(directory)
        self.data_dir = data_dir

    def _snapshot_bytes(self) -> bytes:
        from src.report_storage import managed_snapshot_bytes

        def open_regular(path: str, flags: int) -> int:
            return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))

        # Retry if publication replaces the legacy name between its confined lookup and open.
        for _ in range(2):
            managed = managed_snapshot_bytes(self.data_dir, self.web_dir)
            if managed is not None:
                return managed
            path, expected = self.lookup_path("report_data.js")
            if expected is None or not stat.S_ISREG(expected.st_mode):
                continue
            try:
                with open(path, "rb", opener=open_regular) as stream:
                    if os.path.samestat(expected, os.fstat(stream.fileno())):
                        return stream.read()
            except OSError as error:
                if error.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.EISDIR):
                    raise
        raise FileNotFoundError("report_data.js")

    def _snapshot_response(self, scope: Scope) -> Response:
        try:
            content = self._snapshot_bytes()
        except FileNotFoundError:
            raise HTTPException(404, headers={"Cache-Control": "no-store"}) from None
        except PermissionError:
            raise HTTPException(401, headers={"Cache-Control": "no-store"}) from None
        # The pointer can change immediately after open. Derive body and headers from one read.
        headers = {"Cache-Control": "no-store", "ETag": f'"{sha256(content).hexdigest()}"'}
        request_headers = Request(scope).headers
        response = Response(
            content if scope["method"] == "GET" else b"",
            media_type="text/javascript",
            headers={**headers, "Content-Length": str(len(content)), "Accept-Ranges": "none"},
        )
        if request_headers.get("if-none-match") == "*" or self.is_not_modified(response.headers, request_headers):
            return Response(status_code=304, headers=headers)
        return response

    async def get_response(self, path: str, scope: Scope) -> Response:
        if path == "report_data.js" and scope["method"] in {"GET", "HEAD"}:
            return await asyncio.to_thread(self._snapshot_response, scope)
        return await super().get_response(path, scope)


app.mount("/", DashboardFiles(WEB, data_dir=Path(DATA).parent), name="web")

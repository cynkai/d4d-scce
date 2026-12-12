# 보안

SCCE는 해커톤 프로토타입이다. **합성 데이터로 내 컴퓨터에서 돌리는 데모**이며, 로그인이 없고 대시보드 서버는 `127.0.0.1`에서만 연다(`run.sh`). 인터넷이나 공유 네트워크에 공개 배포하는 것은 지원하지 않는다.

## 무엇을 막는가

| 위협 | 막는 방법 | 확인하는 테스트 |
|---|---|---|
| 내가 방문한 웹사이트가 DNS 리바인딩으로 대시보드나 `/api/*` 응답을 읽기 | 모든 요청의 `Host`가 `localhost`·`*.localhost`·`127.0.0.1`·`[::1]`이 아니면 403 (`api/server.py` `local_only`) | `tests/test_api.py` `test_non_local_host_is_refused_before_any_handler` |
| 웹사이트가 내 브라우저를 통해 `POST /api/refresh`를 불러 파이프라인을 다시 돌리게 하기(CSRF) | GET·HEAD·OPTIONS가 아닌 요청은 `Sec-Fetch-Site`가 `cross-site`·`same-site`이거나 `Origin`이 `Host`와 다르면 파일을 건드리기 전에 403. `Origin`을 보내지 않는 로컬 도구(curl 등)는 통과 | `tests/test_api.py` `test_cross_site_refresh_is_refused_without_touching_files` |
| 보고서에 들어간 문자열·값(업체 차수, 캠페인 신뢰도 등)이 대시보드에서 마크업이나 스크립트로 실행 | 화면은 보고서 값을 HTML에 넣기 전에 `esc()`(`& < > " '` 이스케이프)를 거치고, 선택자에 넣는 업체 ID는 `CSS.escape()`를 거친다 (`web/app.js`) | `scripts/verify_report_escaping.py` (CI browser-smoke) |

## 막지 않는 것 (범위 밖)

- **인증.** 같은 컴퓨터의 다른 프로그램은 `127.0.0.1:8000`에 접속할 수 있다. `--host 0.0.0.0` 등으로 밖에 여는 구성은 안전하지 않다.
- **실데이터.** 저장소의 데이터는 모두 합성이다(`scripts/generate_synthetic.py`). 실제 유출 자격증명이나 실제 협력사 정보를 넣고 돌리는 용도로 만들지 않았다.
- **평가 수치.** 정밀도·재현율은 합성 정답셋 기준이다. 실운용 성능을 뜻하지 않는다([docs/EVALUATION.md](docs/EVALUATION.md)).

## 취약점을 찾았다면

공개 이슈에 재현 방법을 그대로 적지 말고, 이 저장소의 **Security 탭 → Report a vulnerability**(GitHub 비공개 취약점 신고)를 이용해 달라. 그 메뉴가 보이지 않으면 세부 내용 없이 "보안 문의"라는 제목의 이슈만 열어 달라.

지원하는 버전은 `main` 브랜치 하나다.

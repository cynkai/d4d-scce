# 설계

- [핵심 정의 — 무엇을 계산하는가](#핵심-정의--무엇을-계산하는가)
- [아키텍처](#아키텍처)
- [스코어링 철학 (A안) — Compromise Likelihood Score](#스코어링-철학-a안--compromise-likelihood-score)
- [규정 (B-1) 준수](#규정-b-1-준수)

## 핵심 정의 — 무엇을 계산하는가

**SCCE는 협력사의 보안 수준(CVSS류 취약점 점수)을 평가하지 않는다.** MFA·보안장비 도입 여부는 보지 않는다.
대신 유출·감염·상관 **증거**만으로 **현재 침해 가능성(Compromise Likelihood)**을 계산한다.

> ❌ Security Weakness Score — "이 회사는 보안이 취약하다"
> ✅ Compromise Likelihood Score — "이 회사는 지금 뚫렸거나 뚫리는 중일 가능성이 높다"

한 문장으로: **"협력사의 보안 수준을 평가하는 시스템이 아니라, 여러 보안 증거를 종합해 지금 가장 먼저 대응해야 할
협력사를 찾아주는 증거 기반 공급망 침해 조기경보 시스템."** SIEM·Evidence Ledger·Campaign Correlation·
공격 타임라인·대응 권고는 전부 이 하나의 목적을 뒷받침하는 요소다.

### 알려진 한계 — 관측편향(Observability Bias) "합성 데이터는 정답이 설계되어 있어 상한이 나오기 쉽다, 실데이터에서는 다를 수 있다."

**SCCE는 협력사가 실제로 몇 번 침해당했는지 알 수 없다.** 볼 수 있는 건 "침해 사실"이 아니라
"다크웹·인포스틸러 채널에 관측 가능한 흔적을 남겼는가"뿐이다. 어떤 협력사가 10번 뚫렸어도 그 흔적이
공격자 쪽 유통망(재판매·재유출)에 전혀 노출되지 않았다면 SCCE는 그 협력사를 볼 수 없다.

이건 SCCE만의 결함이 아니라 **외부관측 기반 위협 인텔리전스 전체의 구조적 특성**이다 — 관측 여부를 가르는
변수는 회사의 공개 의지가 아니라 **공격자가 그 데이터를 시장에 내놨는가**다. 그래서:

- 크리덴셜을 훔쳐 되파는 **범죄형·상용 스틸러 공격**(RedLine 등)은 회사가 조용히 수습해도 공격자 쪽에서
  흔적이 남는 경우가 많다 — 이게 SCCE가 실제로 잘 잡는 영역이며, 문제 #12가 명시한 범위와도 일치한다.
- 데이터를 되팔지 않는 **국가배후형(APT) 침투**처럼 공격자도 흔적을 남기지 않으려는 경우는 SCCE도 못 본다.

그래서 SCCE는 "관측 신호 없음"을 "안전 확인됨"으로 표기하지 않는다. 상태값에 **`NO SIGNAL — 관측 공백`**을
별도로 두어(`LOW`와 시각적으로도 구분: 점선 테두리·중립 회색), 신호가 없는 협력사를 명시적으로
"증거 없음"이라고만 표시한다. 이 한계를 완전히 없애려면 AI가 아니라 **사고 신고를 의무화하는 계약·규제
장치**가 필요하다 — SCCE의 역할은 그 신고 의무가 없거나 지켜지지 않는 지점에서, 공격자 쪽 흔적을 통해
보완적으로 조기경보를 제공하는 것이다.

---

## 아키텍처

```
데이터 소스 ──▶ 매처 ──▶ 스코어러 ──┬─▶ MITRE 매핑
(합성/파트너)   (도메인 상관)  (활성침해   ├─▶ IOC 추출
                              지배)     ├─▶ 신뢰도/출처
                                        └─▶ 캠페인 상관 + 그래프
                                              │
                                    report.json ──▶ FastAPI ──▶ SOC 대시보드
                                              └────────────────▶ report_data.js(오프라인)
```

```
d4d-scce/
  run.sh                     원커맨드 실행
  pipeline.py                오케스트레이션
  requirements.txt
  scripts/generate_synthetic.py   합성 데이터 생성기(캠페인·C2·행위자 주입, 정답셋은 ground_truth.json에 분리)
  scripts/robustness_eval.py      무작위 합성 세계 200개로 캠페인 탐지 평가 → docs/EVALUATION.md
  src/
    adapters.py              mock(합성) / partner(StealthMole 스텁) 어댑터
    matcher.py               유출·스틸러 → 협력사 도메인 상관
    scoring.py               위험 스코어링 (A안: 활성침해 지배)
    siem.py                  ★ SIEM 이벤트 스트림 (원시 신호 → 룰 태그 이벤트 · collect→detect)
    correlation.py           ★ 조율된 공급망 캠페인 탐지 + 관계 그래프
    mitre.py                 ATT&CK 기법 매핑
    ioc.py                   IOC 추출
    enrich.py                신뢰도 / 출처(citation) / 타임라인
    replay.py                ★ 공격 타임라인(Attack Timeline) — 일자별 as-of 스냅샷 + 조기경보 리드타임 증거
    recommender.py           즉시 조치 통보문 생성 (LLM 훅 = CMUX 연결부)
    evaluation.py            정답셋 대조 평가 (캠페인: 구성 로그 Jaccard 매칭, 활성 침해: 나이브 대비)
  api/server.py              FastAPI: /api/report, /api/vendor, /api/advisory, /api/refresh
  web/                       SOC 대시보드 (login.html + index.html + styles.css + app.js)
  schema/README.md           데이터 스키마 계약서
  data/                      synthetic/*.json(원시 신호 + ground_truth.json), report.json
  tests/                     pytest (CI: .github/workflows/tests.yml)
```

## 스코어링 철학 (A안) — Compromise Likelihood Score

    정적 유출 < 감염 사실 < 활성 침해(최근 + 내부망 크리덴셜)

- 시간 감쇠 `0.5 ** (age/30)` — 30일마다 반감(조기경보 = 최신성).
- 임무 영향은 더하지 않고 곱한다(tier2/임무중요 품목, 최대 ×1.4).
- 대시보드 업체 상세에서 이 계산을 "활성침해/유출/감염기기" 신호 축과 "크리덴셜 종류별"(VPN/SSO/Admin/Cloud/Repo) 축,
  두 방향으로 시각화해 "왜 이 점수인가"를 5초 안에 보여준다.

## 규정 (B-1) 준수

- 회사명·도메인·행위자·C2 **전부 가공(fictional)**. 도메인·메일은 예약 도메인(RFC 2606), IP는 문서 전용 대역(RFC 5737).
- 기존 CMUX(LLM 로그 분석)는 `recommender.llm_summarize()` 훅으로 연결 가능 — 발표 시
  "현재 데모는 오프라인 재현성을 위한 템플릿 기반, CMUX/LLM은 확장 훅"이라고 구분해 설명할 것.
- StealthMole 등 파트너 피드는 현재 `PartnerAdapter` 확장 지점으로 남겨둔 상태다. 발표에서는
  "실제 연동 완료"가 아니라 "피드 접근 시 어댑터만 교체"라고 말한다.

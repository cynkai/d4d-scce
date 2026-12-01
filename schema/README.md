# D4D T2 #12 — 데이터 스키마 계약서

방산 공급망 자격증명 노출 조기경보. 세 개의 raw 신호 소스로 파이프라인을 구동한다.
**데이터는 raw 신호만 담는다. 위험 점수는 스코어링 엔진이 계산한다.** (관심사 분리)

기준일(TODAY) = `2026-07-04`. 시드 고정 → 데모 재현 가능.

---

## 1. `vendors.json` — 협력사 자산 인벤토리

매칭의 기준점. 유출/스틸러 신호를 이 도메인 목록에 상관시킨다.

| 필드 | 타입 | 의미 |
|---|---|---|
| `vendor_id` | str | `V001`… 고유 ID |
| `name` | str | 회사명 (전부 가공) |
| `tier` | int | 1=1차, 2=2차. **말단(2차)일수록 표적** — 배경 반영, 가중 가능 |
| `domains` | [str] | 이메일/웹 도메인. 매칭 키 |
| `criticality` | str | 공급 품목 임무 중요도 → **impact 가중**에 사용 |
| `employees` | int | 규모(노출 표면 참고) |

## 2. `leaked_credentials.json` — 유출 자격증명

콤보리스트/브리치/다크웹에 떠도는 email:password. **낮은 강도 신호**(오래됨·정적).

| 필드 | 타입 | 의미 |
|---|---|---|
| `record_id` | str | `L00001`… |
| `email` / `domain` | str | 이메일의 호스트 부분을 협력사 도메인과 매칭 |
| `vendor_id` | str\|null (선택) | 원본에 표시된 협력사 ID. 보고서는 이메일 도메인으로 업체를 판정 |
| `is_corporate` | bool (선택) | 원본에 표시된 협력사 여부 |
| `password_type` | `plaintext`\|`hash` | 평문이면 즉시 악용 가능 → 가중↑ |
| `source` | str | `combolist:*` / `breach:*` / `darkweb_forum:*` / `telegram_channel:*` |
| `first_seen` | date | 최초 관측일. **최근일수록 가중↑** |

## 3. `stealer_logs.json` — 인포스틸러 감염기기 로그

**핵심 신호원.** 감염된 실기기에서 통째로 털린 자격증명. 활성 침해의 직접 증거.

| 필드 | 타입 | 의미 |
|---|---|---|
| `log_id` | str | `S00001`… |
| `stealer_family` | str | RedLine/Lumma/Vidar/StealC/Raccoon |
| `infection_date` | date | 감염일. **최근일수록 활성 위험↑** |
| `machine_id` | str | 감염 단말 식별자 |
| `country` | str | KR 등 |
| `vendor_id` | str\|null (선택) | 원본에 표시된 협력사 ID. 보고서는 각 `credentials[].url`의 호스트로 업체를 판정 |
| `is_corporate` | bool (선택) | 원본에 표시된 회사 자격증명 포함 여부 |
| `active_compromise` | bool | **파생 신호** — 회사 도메인 + HIGH 카테고리 유출 시 true |
| `credentials` | [obj] | 이 기기가 흘린 자격증명 목록 |

`credentials[]` 항목:

| 필드 | 의미 |
|---|---|
| `url` | 유출된 로그인 URL |
| `category` | 서비스 분류 (아래) |
| `username` | 계정 |
| `password_type` | 스틸러는 통상 `plaintext` |

### category 심각도 (스코어링 입력)

- **HIGH (활성 침해 신호):** `vpn`, `sso`, `admin_panel`, `cloud_console`, `code_repo`
  → 협력사 내부망 직접 진입 가능. 최근 감염 + HIGH = **즉시 조치 권고 트리거**.
- **LOW:** `webmail`, `saas`, `generic`

---

## 스코어링 엔진이 소비하는 방식 (다음 단계 = 아키텍처)

업체별 위험점수 = 대략 아래 신호의 가중합:

```
risk(vendor) =
      w1 * (유출 크리덴셜 수, 최근·평문 가중)
    + w2 * (스틸러 감염기기 수)
    + w3 * (활성 침해 = 최근 HIGH 카테고리 유출)   <-- 가장 큰 가중
    + w4 * (criticality / tier 임무 영향)
```

`active_compromise == true` 이고 `infection_date`가 최근이면 위험을 급상승시키고
**즉시 조치 권고 통보문**을 자동 생성한다. (히어로 케이스: V007 태성회로)

> `active_compromise`는 데모 편의를 위해 데이터에 미리 표기돼 있지만,
> 스코어링 엔진은 `credentials[].category` + `infection_date`를 직접 보고
> 재계산하는 게 정석이다. 그래야 "우리가 판정한다"가 성립.

## 보고서의 협력사 순위와 위험 비중

`rank_analytics.rank`는 전체 협력사를 위험점수 내림차순으로 정렬한 위치다. 동점은 입력 순서를 따른다.
대시보드에서 목록을 검색하거나 정렬해도 이 순위를 표시한다. ‘상위 %’는 순위를 전체 업체 수로 나눈 비율이다.

`portfolio.median_score`는 업체 수가 짝수이면 가운데 두 점수의 평균이다. 업체가 없으면 중앙값은
`null`이고 총점은 0이다. 전체 점수가 0이면 업체별 `portfolio_share_pct`는 `null`이다.
전체 점수가 양수일 때 0점인 업체의 비중은 0%다.

## 대응 조치 후 예상 잔여위험

업체별 `response_impact`는 제안한 조치를 모두 적용했을 때의 모형 추정치다.
`actions[].risk_reduction`은 각 조치에 배정한 점수다. 조치 전 점수가 12점을 넘으면
12점까지의 차이와 조치 점수의 합 중 작은 값만큼 줄인다. 12점 이하이면 원래 점수를 유지한다.
예를 들어 6.5점인 업체는 조치 후에도 6.5점이고, 예상 감소율은 0%다.
조치 전 점수가 0이면 `risk_reduction`은 0점이고 `risk_reduction_pct`는 `null`이다.

## 활성 침해 평가

`evaluation.active_compromise_detection`은 정답과 대조한 로그 수(`evaluated_logs`)와 TP, FP, FN, TN 건수를 제공한다.
F1은 `2 × TP / (2 × TP + FP + FN)`이다. 양성 정답과 양성 판정이 모두 없으면 F1은 `null`이다.
오탐이나 미탐이 있고 맞힌 양성이 0건이면 F1은 0이다. 정답셋 자체가 없으면 `evaluation`이 `null`이다.

`false_positive_reduction`은 기준 규칙의 오탐 건수에서 SCCE의 오탐 건수를 뺀 값이다. 양수는 감소, 음수는 증가를 뜻한다.
`false_positive_reduction_pct`는 이 차이를 기준 규칙의 오탐 건수로 나눈 백분율이다. 기준 규칙의 오탐이 0건이면
건수 차이는 그대로 제공하고 백분율은 `null`로 표시한다.

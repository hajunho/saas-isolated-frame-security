# SaaS Isolated Frame Security Kit

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Node CI](https://github.com/hajunho/saas-isolated-frame-security/actions/workflows/ci.yml/badge.svg)](https://github.com/hajunho/saas-isolated-frame-security/actions/workflows/ci.yml)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-06b6d4.svg)](CONTRIBUTING.md)

> **SaaS 민감 입력 폼 교차 출처 격리 프레임(Cross-Origin Isolated Sandbox Frame) + 7계층 심층 방어(Defense-in-Depth) & 실시간 공격 대응 레퍼런스 키트 + 중소기업(SME) FE 바이브 코딩 보안 정책·마스터 프롬프트 + 한국/글로벌 CISO 리소스 허브**
>
> *A vendor-neutral, open-source SaaS security architecture & reference kit combining Cross-Origin Sandbox Framing, Single-Use Origin-Bound Frame Tokens, 7-Layer Defense-in-Depth (Pure ASGI Gateway, Strict JWS, CWE-502 Zero-Pickle HMAC JSON, XXE/SSRF DNS-Pinning, Docker Dual-Chain Fake Port Trap), an SME Frontend Vibe-Coding Security Governance & Master Prompt Kit, and a Korean/Global CISO Resource Hub — initiated by **Junho Ha (하준호)** at **Yejin Co., Ltd. (주식회사 예진 · ZeliAI)**.*

---

## 왜 이 저장소를 공개했나요? (Why We Open-Sourced This)

클라우드 SaaS 환경이 보편화되고 **브라우저 확장 프로그램 · 서드파티 분석 스크립트 · 출처 제한형 AI 브라우저 에이전트**가 일상적으로 동작하는 시대가 되면서, 민감한 입력 폼(관리자 포인트/권한 조정, API 키 등록, 결제·구독 변경, 계정 탈퇴, 중요 티켓 제출)을 메인 앱 DOM과 그대로 섞어 두는 구조는 점점 더 큰 위험에 노출되고 있습니다.

이 저장소는 특정 기업의 내부 코드나 비공개 인프라를 포함하지 않고, **전담 보안·법무팀이 없는 중소기업(SME)을 포함한 모든 SaaS 서비스 운영자 · 보안 엔지니어 · CISO가 자기 서비스와 보안 정책에 바로 적용할 수 있도록 완전히 일반화(Generalized)한 보안 설계 패턴, Nginx/Caddy 헤더 템플릿, 1회용 프레임 토큰 레퍼런스 코드, AI 바이브 코딩(Vibe Coding) FE 보안 정책·마스터 프롬프트, 그리고 국내외 보안 기관(KISA 등) 리소스 목록**을 무료 오픈소스(MIT)로 제공합니다.

🤝 **함께 만들어 가는 SaaS 보안 오픈소스**: 다른 프레임워크 어댑터(Next.js, Vue, FastAPI, Spring Boot, Cloudflare Workers 등), 실무 보안 헤더 프리셋, 국내외 CISO 참고 기관/가이드 제안을 **Pull Request 및 Issue로 적극 환영합니다!**

---

## 실제로 난 사고에서 시작하기 (한국과 해외, 2025~2026)

보안 담당자가 없는 회사라면 여기부터 보세요. 최근 한국과 해외에서 알려진 사고에서 무엇이 잘못됐는지 모으고, 그 문제를 줄이는 코드와 문서가 **이 저장소의 어디에 있는지** 연결했습니다.

| 알고 싶은 것 | 볼 곳 |
|---|---|
| 작은 회사가 먼저 할 일 9가지 | [사고 지도 1장](docs/KOREA_INCIDENTS_2025_2026.md#1-작은-회사가-먼저-할-일) |
| 사고에서 되풀이된 문제와 대비책이 있는 파일 | [사고 지도](docs/KOREA_INCIDENTS_2025_2026.md) |
| 한국 사고 하나하나의 내용과 출처 | [2027년](docs/korea/2027.md), [2026년 12월](docs/korea/2026-12.md), [2026년의 다른 달](docs/korea/2026.md), [2025년까지](docs/korea/2025.md), [문제별 목록](docs/korea/BY_PROBLEM.md) |
| 개인정보보호위원회가 조사해 처분한 결정 | [결정 목록](docs/KOREA_DECISIONS_2025_2026.md) |
| 일본과 다른 나라의 사고와 대응 (현지 말이나 영어, 그리고 한국어) | [해외 사고](docs/WORLD_INCIDENTS_2025_2026.md) |
| 매달 30분 점검 | [중소기업 운영 점검](templates/sme-ops/README.md) |
| 점검 도구를 쓰고 싶은데 Python이 처음이다 | [점검 도구 14개를 실행하는 법](templates/sme-ops/TOOLS.md) |
| 정부가 2027년 3월까지 점검하라고 한 네 가지 | [점검하는 법](templates/sme-ops/README.md#정부가-2027년-3월까지-점검하라고-한-네-가지) |
| AI로 만든 앱을 손님에게 열어도 되는지 | [열기 전 30분 점검](templates/sme-ops/APP_BEFORE_RELEASE.md) |
| KISA 같은 곳에서 점검과 도움을 받고 싶다 | [받을 수 있는 도움과 전화번호](templates/sme-ops/FREE_HELP.md) |
| 지금 사고가 났다 | [첫 1시간 순서표와 신고·통지 초안](templates/sme-ops/INCIDENT_NOTICE.md) |
| 속아서 돈을 보냈다, 바뀐 계좌로 보내 달라는 메일을 받았다 | [송금 사기를 막는 한 장](templates/sme-ops/PAYMENT_FRAUD.md) |
| 외국에 사는 고객의 정보도 유출됐다 | [나라별 신고 기한과 법 조문](docs/world/RULES.md), [영어·일본어 안내문 초안](templates/sme-ops/OVERSEAS_CUSTOMER_NOTICE.md) |

- 대비책마다 **있음, 일부, 없음, 모름**을 적었습니다. 모자란 점과, 이 자료를 정리한 AI(Claude Opus 5.6)도 모르는 것도 그대로 적었습니다.
- 대비책이 "있음"이어도 그 사고를 막을 수 있었다는 뜻은 아닙니다.
- 자료를 이어서 고치는 방법은 사람과 AI 모두 [AGENTS.md](AGENTS.md)를 보면 됩니다.

> *English: an incident-to-defense map of publicly reported security incidents (2025–2026) in Korea, Japan and other countries. Each entry has its sources, and gaps and unknowns are stated as such. The [incidents outside Korea](docs/WORLD_INCIDENTS_2025_2026.md) and the [breach notification rules of 16 countries and regions](docs/world/RULES.md) are written in the local language or in English first, with a Korean translation below.*

---

## 핵심 아키텍처 (Cross-Origin Isolated Sandbox Pattern)

```mermaid
flowchart LR
  U["사용자 브라우저"] --> P["메인 SaaS 앱<br/>https://app.example.com"]
  P -->|"1) 세션 검증 후 1회용 5분 토큰 발급"| API["백엔드 API<br/>https://api.example.com"]
  API -->|"2) Scoped Frame Token (HMAC/JTI)"| P
  P -->|"3) sandbox iframe 마운트<br/>+ nonce 검증 postMessage"| S["교차 출처 격리 프레임<br/>https://sandbox.example-secure.net"]
  S -->|"4) 민감 입력값 직접 제출<br/>(Origin 헤더 + 1회용 토큰 소비)"| API
  S -->|"5) 원문 없이 영수증 ID만 전달"| P
```

### 핵심 설계 4원칙
1. **별도 출처(Cross-Origin / Cross-Site) 격리**: 메인 앱(`app.example.com`)과 민감 폼(`sandbox.example-secure.net`)의 출처(가능하면 최상위 도메인 eTLD+1까지)를 분리해 브라우저 **Same-Origin Policy(SOP)** 경계를 강제합니다.
2. **최소 권한 `iframe sandbox` + 엄격한 CSP 잠금**:
   - `<iframe sandbox="allow-scripts allow-forms allow-same-origin" referrerpolicy="no-referrer">`
   - 격리 출처 응답 헤더: `Content-Security-Policy: frame-ancestors https://app.example.com; default-src 'none'; script-src 'self'` (서드파티 스크립트 0개, 클릭재킹 차단).
3. **1회용 · 단기 · 출처 바인딩 프레임 토큰 (Scoped Frame Token)**:
   - Safari ITP / 크롬 서드파티 쿠키 차단 환경에서도 안정적으로 동작하도록, 메인 세션 쿠키/JWT를 넘기지 않고 **5분 만료 · 특정 작업(`purpose`) 전용 · `Origin` 검증 · 재사용(Replay) 차단(`jti`)** 토큰만 핸드셰이크합니다.
4. **민감 데이터 역유출 차단**:
   - 제출은 격리 프레임 → 백엔드로 직접 수행하고, 부모 창에는 비밀번호·API 키 원문이 아닌 `{ receiptId }` 같은 비민감 완료 신호만 돌려줍니다.

---

## 정직한 위협 모델: 단독으로 막히는 범위 vs 보완 통제가 필요한 한계

CISO와 보안 담당자가 과장 없이 도입 범위를 결정할 수 있도록, **이 기법이 기술적으로 보장하는 방어 범위와 한계**를 명확히 구분합니다.

| 위협 유형 | 교차 출처 격리 프레임 단독 방어 | 권장 보완 통제 (Defense-in-Depth) |
|---|:---:|---|
| 메인 앱 서드파티 스크립트 / 잠재적 XSS의 입력값 직접 읽기 | ✅ **입력값 직접 탈취 차단** (SOP 경계) | 부모 페이지 엄격한 CSP, 서브리소스 무결성(SRI) — 위장 폼 바꿔치기 방어 |
| 출처 제한형 AI 브라우저 에이전트의 자동 읽기·자동 입력 | ✅ **차단** (Origin 격리) | 민감 작업 전 Passkey(WebAuthn) 재인증 |
| 외부 사이트의 클릭재킹(Clickjacking) 악용 | ✅ **차단** (`frame-ancestors`) | 부모 `Origin`이 검증된 프레임 토큰 없이는 제출 거부 (2차 방어) |
| 제출 토큰 탈취 후 재전송(Replay) / 타 용도 오용 | ✅ **차단** (`jti` 1회 소비 · `purpose` 바인딩) | Redis `SET NX EX` 기반 멀티노드 소비 |
| 장악된 부모 페이지의 위장 폼 바꿔치기 · 전체 권한 브라우저 자동화(Playwright/CDP) · 전체 사이트 권한 확장 프로그램 · OS 레벨 매크로 / Vision 좌표 클릭 봇 | ⚠️ **단독 차단 불가** | 부모 페이지 **CSP/SRI**, **Passkey(FIDO2) Step-Up 재인증**, 레이트 리밋, 행동/봇 검증, 감사 로그 |

> 상세 설계 및 구현 주의사항(비밀번호 관리자 자동완성 호환성 등)은 [docs/ARCHITECTURE_AND_THREAT_MODEL.md](docs/ARCHITECTURE_AND_THREAT_MODEL.md)와 [docs/CISO_CHECKLIST.md](docs/CISO_CHECKLIST.md)를 참고하세요.

---

## 중소기업(SME)을 위한 FE 바이브 코딩 보안 정책 & 마스터 프롬프트

AI 코딩 도구(Cursor · Antigravity · Claude Code · Copilot 등)를 활용한 **바이브 코딩(Vibe Coding)** 이 보편화되면서, 전담 보안팀이 없는 중소기업·스타트업에서도 사내 개발보안지침과 AI 코딩 규칙을 즉시 수립할 수 있도록 **법적 조항 형식의 FE 마스터 프롬프트 · PR 체크리스트 · 대한민국 법령 검토 가이드**를 함께 제공합니다.

### 3대 핵심 거버넌스 원칙
1. **기본 보안 기준선 의무 적용**: 모든 FE 개발 마스터 프롬프트([`templates/vibe-coding/FE_MASTER_PROMPT.md`](templates/vibe-coding/FE_MASTER_PROMPT.md))는 이 저장소의 FE·브라우저 경계 보안 통제(교차 출처 격리 프레임, 최소 권한 `sandbox`, 1회용 프레임 토큰 & CSPRNG `nonce`, 엄격 `postMessage`, `domSanitize` Prototype Pollution/`safeHref`/JSON-LD 이스케이프, CSP3·SRI·Fetch Metadata·PII 무유출)를 기본값으로 적용합니다.
2. **추가 보안 처리의 상류 PR 기여 의무**: FE 개발 중 이 저장소에 없는 신규 보안 처리를 구현한 경우, 사내 기밀·영업비밀·개인정보를 완전히 제거·일반화(`Zero Internal Data Policy`)하고 소속 조직의 오픈소스 반출 승인을 거쳐 이 저장소에 Pull Request로 기여합니다.
3. **바이브 코딩 보안 미적용·임의 프롬프트 사용 시 커밋 실행자('사람') 책임 귀속**: AI는 법적 권리·의무의 주체가 아니므로, 이 저장소의 바이브 코딩 보안 사안을 적용하지 않거나 임의의 프롬프트로 보안 통제를 누락·우회하여 코드를 반영한 경우 발생하는 보안 책임은 **해당 `commit`을 실행한 사용자 또는 바이브 코딩 산출물을 최종 `commit`한 자연인('사람')에게** 귀속됩니다.

### 5분 도입 (대상 FE 저장소에 바로 복사)
```bash
# 1) AI 코딩 도구 Rules에 법적 조항형 FE 마스터 프롬프트 배치 (AGENTS.md / .cursor/rules / Copilot 등)
cp templates/vibe-coding/FE_MASTER_PROMPT.md <your-fe-repo>/AGENTS.md

# 2) GitHub PR 템플릿에 보안 점검 및 커밋 실행자('사람') 책임 확인 체크박스 배치
mkdir -p <your-fe-repo>/.github
cp templates/vibe-coding/PULL_REQUEST_TEMPLATE.md <your-fe-repo>/.github/pull_request_template.md
```

> 📖 **전체 정책 가이드 & 법적 검토 보기**: [docs/FE_VIBE_CODING_SECURITY_POLICY.md](docs/FE_VIBE_CODING_SECURITY_POLICY.md) (개인정보 보호법·민법 제756조·근로기준법 제20조/제94조·저작권법 제9조·부정경쟁방지법 검토, **임직원 개발보안지침/서약서 및 외주 계약 특약 편입용 표준 조항 초안** 포함) · 5분 적용 키트: [templates/vibe-coding/](templates/vibe-coding/README.md)

---

## 빠른 시작 (1~2분 로컬 검증)

외부 패키지 설치 없이 Node.js(22 이상)와 Python(3.11 이상)만으로 **단위 테스트**와 **이중 출처(`localhost:4100` ↔ `127.0.0.1:4200`) 격리 데모**를 즉시 실행할 수 있습니다.

```bash
# 1) Node.js 테스트: 7계층 게이트웨이, 1회용 프레임 토큰, 로그인·권한·승인·송금·AI 한도·암호화·기록 모듈, 데모 서버, DOM 새니타이저, 사고 지도 도구
node --test reference/backend-node/*.test.js reference/frontend-react/domSanitize.test.js tools/*.test.js

# 2) Python 테스트: 7계층 방어와 레드팀 자가 점검, 중소기업 운영 점검 도구 (경고도 오류로 처리)
python -W error -m unittest discover -s reference/backend-python-fastapi -v
python -W error -m unittest discover -s reference/ops-python -v

# 3) 이중 출처(Parent <-> Cross-Origin Sandbox Frame) 데모 서버 실행
LOG_FETCH_METADATA=1 node reference/backend-node/server.js
# 브라우저에서 http://localhost:4100 접속 후 "SOP 차단 테스트" 및 제출 흐름 확인
# http://127.0.0.1:4200/form 을 주소창에 직접 열면 403 (Fetch Metadata: 폼은 iframe 안에서만)

# 4) (선택) 실제 브라우저 3종으로 Fetch Metadata 차단 재현 — Playwright 필요, CI 미포함
#    npm i --no-save playwright && npx playwright install chromium firefox webkit
node reference/backend-node/fetchMetadata.e2e.js chromium firefox webkit
```

---

## 저장소 구성

| 경로 | 설명 |
|---|---|
| [docs/KOREA_INCIDENTS_2025_2026.md](docs/KOREA_INCIDENTS_2025_2026.md) | **한국 침해사고 2025~2026: 되풀이된 문제, 먼저 할 일, 대비책이 있는 파일, 모자란 점, 모르는 것** ([사고 목록](docs/korea) · [개인정보보호위원회 결정 목록](docs/KOREA_DECISIONS_2025_2026.md) · [원본 데이터 JSON](docs/KOREA_INCIDENTS_2025_2026.json) · [문서 생성·검사 도구](tools/incident_map.js)) |
| [docs/WORLD_INCIDENTS_2025_2026.md](docs/WORLD_INCIDENTS_2025_2026.md) | **해외 침해사고 2025~2026: 일본, 미국, 유럽 등의 사고와 회사·당국의 대응. 현지 말이나 영어로 쓴 요약 아래에 한국어 번역이 있습니다** ([나라별 신고 규정과 법 조문](docs/world/RULES.md) · [원본 데이터 JSON](docs/WORLD_INCIDENTS_2025_2026.json) · [문서 생성 도구](tools/incident_world.js)) |
| [AGENTS.md](AGENTS.md) | 이 저장소를 이어서 고칠 사람과 AI를 위한 안내 (사고 추가 순서, 정직하게 쓰는 규칙, 갱신 기록) |
| [templates/sme-ops/](templates/sme-ops/README.md) | **중소기업 운영 점검: 매달 30분 점검표, [직원 PC·사칭 연락·클라우드 서비스 설정](templates/sme-ops/STAFF_AND_SAAS.md), [업체 계약 조항 초안](templates/sme-ops/VENDOR_CLAUSES.md), [사고 첫 1시간과 신고·통지 초안](templates/sme-ops/INCIDENT_NOTICE.md)**. 상황별 문서: [송금 사기](templates/sme-ops/PAYMENT_FRAUD.md) · [본인 확인](templates/sme-ops/IDENTITY_CHECK.md) · [연결한 서비스](templates/sme-ops/CONNECTED_SERVICES.md) · [밤과 주말의 알림](templates/sme-ops/ALERT_DUTY.md) · [긴 중단](templates/sme-ops/OUTAGE_PLAN.md) · [계정·사이트·서류 없애기](templates/sme-ops/RETIRE_AND_DISPOSE.md) · [무엇을 얼마나 보관하나](templates/sme-ops/KEEP_AND_DELETE.md) · [ERP 서버와 저장장치(NAS)](templates/sme-ops/ERP_AND_NAS.md) · [CCTV와 공유기](templates/sme-ops/CCTV_AND_DEVICES.md) · [AI로 만든 앱을 열기 전에](templates/sme-ops/APP_BEFORE_RELEASE.md) · [해외 고객 안내문](templates/sme-ops/OVERSEAS_CUSTOMER_NOTICE.md) |
| [templates/remote-access/](templates/remote-access/README.md) | SSH·VPN·유지보수 업체 접속을 잠그는 순서와 설정 파일 |
| [templates/supply-chain/](templates/supply-chain/README.md) | 새로 나온 패키지를 며칠 기다렸다 설치하고, 설치 스크립트를 막는 설정 (npm · pnpm · pip · uv · Dependabot · GitHub Actions). 악성 버전 소식을 들었을 때와 모르는 사람에게 폴더를 받았을 때의 순서 |
| [templates/nginx/uploads-no-exec.conf](templates/nginx/uploads-no-exec.conf) · [checkout-csp.conf](templates/nginx/checkout-csp.conf) | 올라온 파일이 실행되지 않게 따로 내주는 Nginx 설정, 결제 화면에 정해 둔 스크립트만 허용하는 Nginx 설정 |
| [templates/apache/leftover-files.htaccess](templates/apache/leftover-files.htaccess) · [templates/iis/leftover-files.web.config](templates/iis/leftover-files.web.config) | 홈페이지 폴더에 남은 DB 사본과 옛 설정 파일을 내주지 않는 설정: Apache용(임대 서버의 `.htaccess`에 붙여 넣기)과 윈도우 서버의 IIS용(`web.config`) |
| [reference/ops-python/](reference/ops-python) | 처음이면 [실행하는 법](templates/sme-ops/TOOLS.md)부터 봅니다. **설치가 필요 없는 점검 도구 (Python 표준 라이브러리만 사용): [운영 점검](reference/ops-python/sme_ops_check.py) · [밖에서 보이는 것](reference/ops-python/outside_check.py) · [코드에 적힌 키](reference/ops-python/secret_scan.py) · [공개 전 파일 검사](reference/ops-python/publish_check.py) · [홈페이지 폴더에 남은 DB 사본](reference/ops-python/web_folder_check.py) · [기한이 지난 정보 지우기](reference/ops-python/retention_cleanup.py) · [파일 변조와 웹셸](reference/ops-python/file_integrity.py) · [이어 붙인 SQL](reference/ops-python/sql_injection_check.py) · [접속기록에서 물어볼 것](reference/ops-python/access_log_review.py) · [결제 화면의 스크립트](reference/ops-python/page_script_check.py) · [남의 정보가 열리는지](reference/ops-python/two_account_check.py) · [악성 패키지가 있는지](reference/ops-python/lockfile_check.py) · [받은 폴더를 열기 전에](reference/ops-python/received_folder_check.py) · [우리 주소를 쓴 가짜 메일](reference/ops-python/mail_domain_check.py)** |
| [reference/backend-node/loginGuard.js](reference/backend-node/loginGuard.js) · [adminGate.js](reference/backend-node/adminGate.js) · [signingKeyRing.js](reference/backend-node/signingKeyRing.js) | 다른 곳에서 유출된 비밀번호로 들어오는 시도 막기, 관리자 화면의 접속 주소 제한과 2단계 인증, 서명키 교체와 즉시 폐기 |
| [reference/backend-node/objectAccess.js](reference/backend-node/objectAccess.js) · [bulkReadGuard.js](reference/backend-node/bulkReadGuard.js) · [twoPersonApproval.js](reference/backend-node/twoPersonApproval.js) | 정보의 주인 확인, 화면에 필요한 항목만 보내기, 대량 조회 막기, 돈과 자료를 내보낼 때 두 사람 승인 |
| [reference/backend-node/accountRecovery.js](reference/backend-node/accountRecovery.js) · [confirmedAction.js](reference/backend-node/confirmedAction.js) · [payeeGuard.js](reference/backend-node/payeeGuard.js) | 전부터 등록된 연락처로만 하는 비밀번호 초기화(직원이 정말 다시 전화했는지는 코드가 알 수 없습니다), 확인 단계를 건너뛴 송금·변경 막기, 바뀐 계좌 확인과 송금 속도 제한 |
| [reference/backend-node/stopSwitch.js](reference/backend-node/stopSwitch.js) · [agentGuard.js](reference/backend-node/agentGuard.js) | 위험한 기능 하나만 바로 멈추고 두 사람이 다시 켜기, AI가 쓸 수 있는 기능과 요금 한도 |
| [reference/backend-node/uploadGuard.js](reference/backend-node/uploadGuard.js) · [dataAtRest.js](reference/backend-node/dataAtRest.js) · [auditChain.js](reference/backend-node/auditChain.js) · [logMask.js](reference/backend-node/logMask.js) | 올라온 파일의 내용 확인, 저장할 때 암호화와 비밀번호 저장, 고치면 티가 나는 접속기록, 기록에 남는 카드번호와 비밀번호 가리기 |
| [templates/caddy/Caddyfile.hardened](templates/caddy/Caddyfile.hardened) | **2026 하드닝 Caddy 2 리버스 프록시 + 격리 프레임 템플릿 (`trusted_proxies`, 오버라이드/Forwarded 헤더 제거, Slowloris 타임아웃, CSP3 + Reporting-Endpoints, `/admin` DENY)** ([가이드](templates/caddy/README.md)) |
| [templates/nginx/reverse-proxy-hardened.conf](templates/nginx/reverse-proxy-hardened.conf) | **2026 하드닝 Nginx SaaS 리버스 프록시 템플릿 (TLS 1.2/1.3 AEAD, Slowloris 방어, IP별 요청 수 제한, 등록되지 않은 호스트 거절, 오버라이드/Forwarded 헤더 제거, 숨김 파일과 남은 DB 사본 차단, `/admin` DENY)** |
| [templates/nginx/isolated-sandbox-frame.conf](templates/nginx/isolated-sandbox-frame.conf) | 운영용 Nginx 이중 출처 + CSP(`frame-ancestors` · `default-src 'none'`)/Referrer/No-Store 헤더 템플릿 |
| [templates/host-firewall/](templates/host-firewall/README.md) | **Docker 호스트용 L3/L4 포트스캔 함정 (UFW 미끼 포트 + Fail2Ban + `nftables` `input`/`forward` 이중 체인 `drop`, IPv4·IPv6)** |
| [templates/container-hardening/](templates/container-hardening/README.md) | **CIS Docker Benchmark v1.8.0 컨테이너 하드닝 템플릿 (비루트 멀티스테이지 Dockerfile + `read_only` + `noexec` tmpfs + `cap_drop ALL` + CI 자동 감사기)** |
| [templates/vibe-coding/](templates/vibe-coding/README.md) | **중소기업(SME) FE 바이브 코딩 5분 적용 키트 (법적 조항형 `FE_MASTER_PROMPT.md` + 커밋 실행자('사람') 책임 확인 `PULL_REQUEST_TEMPLATE.md`)** |
| [reference/backend-node/securityGateway.js](reference/backend-node/securityGateway.js) | **Node.js 무의존성 7계층 보안 게이트웨이 & HTTP/Express 미들웨어 (Python `security_gateway.py` 1:1 패리티: Host/XFH/RFC 7239 `Forwarded` 421, 오버라이드 400, CL.TE 밀수, 다중 경로 탐색, IPv6 NAT64/IMDS SSRF, `Sec-CH-UA` 정합성, CSP3, `__Host-` 쿠키, `JsonDepthTracker`)** |
| [reference/backend-node/standardWebhook.js](reference/backend-node/standardWebhook.js) | **Node.js 무의존성 Standard Webhooks v1 HMAC-SHA256 서명·검증기 (키 순환, ±300초 타임스탬프, Nonce 재전송 차단)** |
| [reference/backend-node/frameToken.js](reference/backend-node/frameToken.js) | Node.js 무의존성 1회용 스코프 프레임 토큰 발급·검증·재사용 차단 모듈 |
| [reference/backend-node/fetchMetadata.js](reference/backend-node/fetchMetadata.js) | **Node.js 무의존성 Fetch Metadata 정책 (`Sec-Fetch-Site/Mode/Dest`): 리소스 격리 · iframe 전용 폼 문서 · 같은 출처 API · CORS API + 보고 전용 모드** (선택: Chromium·Firefox·WebKit E2E [fetchMetadata.e2e.js](reference/backend-node/fetchMetadata.e2e.js)) |
| [reference/backend-node/server.js](reference/backend-node/server.js) | `localhost:4100` ↔ `127.0.0.1:4200` 실시간 교차 출처 격리 데모 서버 (Fetch Metadata 적용, `unsafe-inline` 없는 격리 프레임 CSP) |
| [reference/backend-kotlin-ktor/FrameTokenService.kt](reference/backend-kotlin-ktor/FrameTokenService.kt) | Kotlin/JVM 백엔드용 범용 1회용 프레임 토큰 레퍼런스 (테스트 프레임워크 없이 실행하는 확인 코드 [FrameTokenServiceCheck.kt](reference/backend-kotlin-ktor/FrameTokenServiceCheck.kt)) |
| [reference/backend-python-fastapi/security_gateway.py](reference/backend-python-fastapi/security_gateway.py) | **Python 무의존성 7계층 방어 레퍼런스 (Strict JWS · Zero-Pickle HMAC JSON · Safe XML · IPv6 NAT64/IMDS SSRF · ASGI 미들웨어에서 불러 쓰는 게이트웨이 판정 · Standard Webhooks · CSP3 리포팅 · RFC 9116 · CIS Docker 감사 · PII/OPSEC 감사 + 단위 테스트)** |
| [reference/backend-python-fastapi/redteam_audit.py](reference/backend-python-fastapi/redteam_audit.py) | **자동화 7계층 OWASP WSTG 무파괴 레드팀 자가 점검 러너 & 단위 테스트** |
| [reference/backend-python-fastapi/fetch_metadata.py](reference/backend-python-fastapi/fetch_metadata.py) | Python 표준 라이브러리 Fetch Metadata 정책 + 경로별 순수 ASGI 미들웨어 (FastAPI `add_middleware` 호환, WebSocket CSWSH 차단) |
| [reference/frontend-react/domSanitize.js](reference/frontend-react/domSanitize.js) | **프론트엔드 Prototype Pollution 방어(`hasOwn`/`safeAssign`) & `safeHref`(`javascript:`/`/\\` 차단) 유틸리티 + 테스트** |
| [reference/frontend-react/IsolatedSecureFrame.jsx](reference/frontend-react/IsolatedSecureFrame.jsx) | React 부모 앱 `<IsolatedSecureFrame />` 래퍼 컴포넌트 (선택: jsdom 동작 확인 [IsolatedSecureFrame.check.js](reference/frontend-react/IsolatedSecureFrame.check.js)) |
| [reference/frontend-react/SandboxFormBridge.js](reference/frontend-react/SandboxFormBridge.js) | 격리 프레임 내부용 `postMessage` 엄격 출처 검증 브릿지 |
| [docs/CISO_PLAYBOOK_BILINGUAL.md](docs/CISO_PLAYBOOK_BILINGUAL.md) | **한국어/English CISO & 보안 엔지니어링 30일 도입 플레이북 · 언어별 패리티 매트릭스 · 초동 15분 IR & 72시간 PIPC/KISA 신고 체크리스트** |
| [docs/COMPLIANCE_CROSSWALK_2026.md](docs/COMPLIANCE_CROSSWALK_2026.md) | **6대 컴플라이언스 교차 매핑 (KISA ISMS-P · 개인정보보호법 PIPC · ISO/IEC 27001:2022 · OWASP Top 10/ASVS v5.0 · NIST CSF 2.0)** |
| [docs/ARCHITECTURE_AND_THREAT_MODEL.md](docs/ARCHITECTURE_AND_THREAT_MODEL.md) | 교차 출처 격리 아키텍처 심층 가이드 & 위협 모델 |
| [docs/DEFENSE_IN_DEPTH_7_LAYERS.md](docs/DEFENSE_IN_DEPTH_7_LAYERS.md) | **7계층 SaaS 심층 방어 · 실시간 봇/스캐너/SSRF/CWE-502 대응 · 15분 IR 플레이북 총정리** |
| [docs/MODERN_2026_THREAT_MATRIX.md](docs/MODERN_2026_THREAT_MATRIX.md) | **2025–2026 최신 SaaS 해킹 기법(WCP/오버라이드 헤더 · 요청 밀수 · Fetch Metadata · OWASP A01 통합 SSRF · AI 에이전트 스캐너) 대응 매트릭스 & P0–P2 로드맵** |
| [docs/SAAS_SECURITY_CONTROLS_OPEN_TAXONOMY.json](docs/SAAS_SECURITY_CONTROLS_OPEN_TAXONOMY.json) | **기계 판독형 오픈 SaaS 7계층 보안 통제 택소노미 JSON (88개 통제 · OWASP Top 10:2025 · CWE · ASVS v5.0 · KISA ISMS-P · NIST CSF 2.0 매핑, MIT)**. ISO 27001:2022 번호는 통제 다섯 개에만 있고, 나머지는 계층이나 묶음별로 [교차 매핑 표](docs/COMPLIANCE_CROSSWALK_2026.md)에 있습니다 |
| [docs/FETCH_METADATA_ISOLATION.md](docs/FETCH_METADATA_ISOLATION.md) | **Fetch Metadata로 격리 프레임 굳히기 — 정책 4종, Chromium·Firefox·WebKit 실측 헤더 값, 도입 순서(PG·OAuth 콜백 예외), 정직한 한계** |
| [docs/CISO_CHECKLIST.md](docs/CISO_CHECKLIST.md) | KISA ISMS-P · OWASP ASVS v5.0 · NIST CSF 2.0 매핑 CISO 도입 체크리스트 |
| [docs/FE_VIBE_CODING_SECURITY_POLICY.md](docs/FE_VIBE_CODING_SECURITY_POLICY.md) | **중소기업(SME) FE 개발 보안 정책 · 바이브 코딩 마스터 프롬프트 · 대한민국 법령 검토(개인정보 보호법·민법·근로기준법) & 사내 규정/외주 특약 초안** |
| [docs/CISO_RESOURCES.md](docs/CISO_RESOURCES.md) | **국내(KISA·CISO협의회·PIPC·FSI 등) 및 글로벌 CISO 보안 기관·가이드 총정리** |

---

## 국내 · 글로벌 CISO 필수 보안 기관 & 리소스 (요약)

전체 상세 목록(가이드 활용법·체크 포인트 포함)은 **[docs/CISO_RESOURCES.md](docs/CISO_RESOURCES.md)** 에 정리되어 있습니다.

### 🇰🇷 국내 주요 보안 기관 · 공식 포털 · 협의회
| 기관 / 단체 | 공식 사이트 | CISO · SaaS 운영자 활용 포인트 |
|---|---|---|
| **KISA (한국인터넷진흥원)** | https://www.kisa.or.kr | 국내 정보보호 정책·보안 가이드라인·취약점 점검 도구 |
| **KISA 보호나라 & KrCERT/CC** | https://www.boho.or.kr | 긴급 보안공지, 최신 웹/SW 취약점 권고, 침해사고 신고 및 대응 |
| **KISA ISMS-P / CSAP 누리집** | https://isms-p.or.kr | 정보보호·개인정보보호 관리체계(ISMS-P) 및 클라우드 보안인증(CSAP) 기준 |
| **개인정보보호위원회 (PIPC)** | https://www.pipc.go.kr | 개인정보보호법 개정 동향, 과징금·시정명령 사례, 안전성 확보조치 기준 |
| **개인정보 포털** | https://www.privacy.go.kr | 개인정보 처리방침·안전조치 실무 가이드, 자가진단 |
| **한국정보보호최고책임자협의회 (한국CISO협의회)** | https://www.cisokorea.org | 국내 기업 CISO 네트워크, 실무 세미나, 산업별 보안 현안 교류 |
| **국정원 국가사이버안보센터 (NCSC)** | https://www.ncsc.go.kr | 공공·클라우드·국가 망보안체계(N²SF) 및 주요 위협 경보 |
| **금융보안원 (FSI)** | https://www.fsec.or.kr | 금융권 수준의 웹·API·인증(FIDO/Passkey)·클라우드 보안 가이드라인 |
| **한국정보보호학회 (KIISC)** | https://www.kiisc.or.kr | 국내 최신 정보보호 연구 논문·학술 행사·기술 동향 |
| **OWASP 서울 챕터 (OWASP Seoul Chapter)** | https://owasp.org/chapters/seoul | OWASP 글로벌 웹 보안 표준 한국어 활동 및 실무 커뮤니티 |

### 🌐 글로벌 표준 · 레퍼런스
- **OWASP Foundation** (Top 10 / ASVS 5.0 / Cheat Sheet Series): https://owasp.org · https://cheatsheetseries.owasp.org
- **FIDO Alliance (Passkey / WebAuthn)**: https://fidoalliance.org
- **NIST Cybersecurity Framework 2.0 & SP 800-63B**: https://www.nist.gov/cyberframework
- **CISA Secure by Design**: https://www.cisa.gov/securebydesign
- **MDN Web Security (CSP · CORS · iframe sandbox)**: https://developer.mozilla.org/en-US/docs/Web/Security

---

## 커뮤니티 참여 및 기여 안내 (Join & Contribute!)

이 프로젝트는 **국내외 SaaS 운영자, 개발자, 보안 담당자, CISO가 함께 안전한 웹 표준을 공유하는 열린 공간**을 지향합니다.

- 💡 **새로운 방어 기법/어댑터 PR**: Next.js Middleware, Cloudflare Workers, FastAPI, Spring Security, Vue/Svelte 예제와 FE 개발·바이브 코딩 과정에서 도출된 추가 보안 처리 패턴(비식별·일반화 필수)을 PR로 공유해 주세요. ([FE 바이브 코딩 보안 정책](docs/FE_VIBE_CODING_SECURITY_POLICY.md))
- 📋 **CISO 리소스·체크리스트 보강**: 실무에 도움이 되는 공식 보안 가이드, 인증 대응 팁, 오탐/우회 주의사항을 공유해 주세요.
- 🐛 **보안 설계 리뷰**: 위협 모델의 빈틈이나 헤더 개선 아이디어는 [Issue](https://github.com/hajunho/saas-isolated-frame-security/issues) 또는 [SECURITY.md](SECURITY.md)로 알려 주세요.

자세한 참여 방법은 [CONTRIBUTING.md](CONTRIBUTING.md)를 확인해 주세요.

---

## Maintainer & License

- **Maintainer**: **Junho Ha (하준호)** — Yejin Co., Ltd. (주식회사 예진 / ZeliAI)
- **License**: [MIT License](LICENSE) — 상업용 SaaS 및 기업 내부 보안 프로젝트에 자유롭게 도입·수정·배포할 수 있습니다.

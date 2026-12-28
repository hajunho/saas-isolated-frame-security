# 아키텍처 및 위협 모델 상세 가이드 (Architecture & Threat Model)

본 문서는 SaaS 웹 애플리케이션의 민감 입력 폼을 **교차 출처 격리 프레임(Cross-Origin Isolated Sandbox Frame)** 으로 분리할 때의 기술 원리, 도메인 선택 기준, 쿠키 제약 해결 방법, 그리고 방어 한계를 정리합니다.

---

## 1. 왜 별도 출처(Cross-Origin / Cross-Site)로 분리하는가?

현대의 SaaS 메인 앱(`https://app.example.com`)에는 마케팅 태그, 채팅 위젯, 에디터 플러그인, 수백 개의 npm 서드파티 패키지가 함께 실행됩니다. 이 환경에서 메인 DOM 안에 관리자 승인 폼·API 키 입력창·결제 폼을 그대로 두면 다음과 같은 위험이 발생합니다.

1. **메인 앱 XSS / 공급망 스크립트 오염 시 즉시 탈취**: 동일한 출처(`Origin`) 안에서는 모든 JS가 DOM `input.value`와 `localStorage`를 읽을 수 있습니다.
2. **출처 기반 브라우저 에이전트/확장 프로그램의 의도치 않은 자동 조작**: 사용자가 `app.example.com`에 대해 자동화 권한을 허용했더라도, 민감 폼이 `sandbox.example-secure.net`에 격리되어 있으면 브라우저의 **Same-Origin Policy(SOP)** 와 출처 경계 정책에 의해 자동 읽기·입력이 차단됩니다.
3. **클릭재킹(Clickjacking) 위험**: `frame-ancestors`가 없는 폼 페이지는 외부 악성 사이트가 투명 iframe으로 감싸 오클릭을 유도할 수 있습니다.

---

## 2. 도메인 분리 전략: 서브도메인 vs 별도 eTLD+1 도메인

| 방식 | 예시 | 장점 | 주의점 / 추천 용도 |
|---|---|---|---|
| **완전 별도 도메인 (Cross-Site, 권장)** | `app.example.com` ↔ `sandbox.example-secure.net` | Same-Site 쿠키·스토리지 공유까지 원천 차단. Microsoft Azure(`portal.azure.com` ↔ `*.azure.net`)와 동일한 최고 수준 격리 | 비밀번호 관리자(Chrome/1Password)가 메인 도메인 비밀번호를 자동완성하지 못함 → **API 키, 관리자 승인, 결제, 고객지원 티켓, 탈퇴 폼에 최적** |
| **전용 서브도메인 (Cross-Origin, Same-Site)** | `app.example.com` ↔ `auth.example.com` | 브라우저 비밀번호 관리자·Passkey(`rpId: example.com`) 호환성이 뛰어남 | **로그인 · 비밀번호 변경 · Passkey 등록 화면에 최적** (쿠키에 `Domain` 와일드카드 설정 금지, `__Host-` 접두어 사용 권장) |

---

## 3. `<iframe sandbox>` 플래그 최소 권한 매트릭스

| 플래그 | 권장 여부 | 이유 |
|---|:---:|---|
| `allow-scripts` | ✅ 필요 | 폼 유효성 검사 및 `postMessage`/API 제출 스크립트 실행 |
| `allow-forms` | ✅ 필요 | 폼 제출 허용 |
| `allow-same-origin` | ✅ 필요 | 격리 프레임이 자기 출처(`sandbox.example-secure.net`)로 인식되어 CSP·CORS `Origin` 헤더를 정확히 전송 |
| `allow-top-navigation` | ❌ **금지** | 격리 프레임이 부모 탭 전체를 피싱 페이지로 리디렉션하는 것 차단 |
| `allow-popups-to-escape-sandbox` | ❌ **금지** | 샌드박스 제약을 벗어난 팝업 생성 차단 |
| `allow-modals` | ❌ 권장 안 함 | `alert()`/`confirm()` 남용 방지 |

> **중요**: `allow-scripts`와 `allow-same-origin`을 함께 쓸 때는 **반드시 iframe이 부모와 다른 출처(Cross-Origin)** 여야 합니다. 같은 출처에 둘을 동시에 쓰면 샌드박스를 스스로 해제할 수 있어 보안 격리 효과가 사라집니다.

---

## 4. 서드파티 쿠키 차단 대응: 1회용 스코프 프레임 토큰 (Scoped Frame Token)

Cross-Site iframe에서는 쿠키가 전송된다고 믿을 수 없습니다. [Safari(ITP)와 Firefox는 기본으로 제한하고, Chrome은 기본으로는 보내지만 시크릿 모드이거나 사용자가 서드파티 쿠키를 끄면 보내지 않습니다](https://developer.mozilla.org/en-US/docs/Web/Privacy/Guides/Third-party_cookies). 이를 억지로 `SameSite=None` 쿠키로 우회하는 대신, **짧은 수명의 1회용 스코프 토큰** 패턴을 사용하는 것이 훨씬 안전합니다.

1. 메인 앱(`app.example.com`)이 인증된 세션으로 백엔드에 `POST /api/frame-token` 요청 (필요 시 **Passkey/WebAuthn Step-Up 재인증** 선행).
2. 백엔드는 다음 클레임이 서명된 토큰(유효기간 3~5분)을 발급:
   - `sub`: 사용자 ID
   - `pur`: 정확히 1개 작업 목적 (예: `admin_credit_adjust`, `api_key_save`)
   - `aud`: 허용된 격리 프레임 출처 (`https://sandbox.example-secure.net`)
   - `jti`: 1회용 고유 식별자 (제출 시 즉시 소비하여 Replay 차단)
3. 부모 앱은 난수 `nonce`를 쿼리로 붙여 iframe을 열고, `SANDBOX_READY` 수신 시 **정확한 `event.origin`과 `event.source === iframe.contentWindow`를 검증한 뒤** `postMessage`로 토큰을 전달합니다.
   - `nonce`는 `crypto.randomUUID()` 또는 `crypto.getRandomValues()`로만 만듭니다. `randomUUID()`는 보안 컨텍스트(HTTPS)에서만 있으므로 그 밖에서는 `getRandomValues()`를 쓰고, `Math.random()` 대체 경로는 두지 않습니다(둘 다 없으면 프레임을 열지 않음).
   - React 등에서 콜백 prop이 effect 의존성에 들어가면 부모가 다시 그려질 때마다 토큰이 새로 발급되고 프레임이 다시 로드됩니다. 콜백은 ref로 읽어 토큰 발급은 마운트(또는 출처·`framePath` 변경)당 한 번으로 묶습니다. `framePath`가 바뀌면 새 문서가 열리므로 새 토큰이 필요합니다(빠뜨리면 프레임이 토큰을 영영 기다림). 같은 경로에서 용도만 바꿀 때는 `key={purpose}`로 다시 마운트해 nonce도 새로 만듭니다.
4. 격리 프레임은 토큰을 **메모리 변수에만 보관**(`localStorage`/`sessionStorage` 저장 금지)하고, 실제 제출 시 `X-Frame-Token` 헤더로 백엔드에 직접 전송합니다.
5. 백엔드는 ① HTTP `Origin` 헤더 == `aud`, ② 서명·만료, ③ `purpose` 일치, ④ `jti` 미사용 여부를 원자적으로 검증(`Redis SET NX EX`)한 뒤 요청을 처리합니다.
   - 검증 함수는 기대 `purpose`·`aud`를 **필수 인자**로 받습니다. 인자를 빠뜨렸을 때 검사를 건너뛰는(fail-open) 구현은 저위험 폼용 토큰으로 고위험 작업을 통과시킵니다(Confused Deputy).
   - **프레임 토큰은 세션 JWT와 다른 전용 비밀키로 서명합니다. 이것이 실제 통제입니다.** 헤더 `typ` 검사는 한 방향만 막습니다. 같은 키로 서명된 세션 JWT가 프레임 토큰으로 통과하는 것은 막지만, 반대 방향은 못 막습니다. 세션 쪽 검증기가 `typ`·`aud`를 보지 않으면 같은 키로 서명된 프레임 토큰이 세션 JWT로 통과합니다. 예컨대 [`jsonwebtoken`의 `verify()`](https://github.com/auth0/node-jsonwebtoken#jwtverifytoken-secretorpublickey-options-callback)는 `typ`를 보지 않고, `aud`는 `audience` 옵션을 줄 때만 확인합니다. 그래서 `typ` 검사는 전용 키 위에 겹치는 방어로만 둡니다.
   - 거절 사유(만료·재사용·용도 불일치)는 서버 로그에만 남기고, 클라이언트에는 하나의 일반 오류 코드만 돌려줍니다.

---

## 5. Defense-in-Depth: 격리 프레임 + 보완 통제 조합

교차 출처 격리 프레임은 **브라우저 DOM/출처 경계(SOP) 계층의 방어선**입니다. 장악된 부모 페이지가 격리 iframe 자체를 똑같이 생긴 가짜 위장 폼으로 바꿔치기하거나 덮어쓰는 공격, 전체 권한 브라우저 자동화(Playwright/CDP)와 전체 사이트 권한 확장 프로그램, OS 레벨 매크로 및 Vision 좌표 클릭 봇은 격리 프레임 단독으로 막을 수 없으므로 다음 통제를 계층적으로 결합해야 합니다.

1. **부모 페이지 엄격한 CSP & 서브리소스 무결성(SRI)**: 부모 DOM 변조 및 위장 폼 치환·오버레이 차단.
2. **피싱 저항형 Step-Up 인증 (Passkey / FIDO2 WebAuthn)**: 관리자 권한 변경, 대량 자산 이동, 계정 삭제 직전 `userVerification: "required"` 생체/기기 재인증.
3. **서버 측 Origin/프레임 토큰 검증 및 레이트 리밋**: 부모 Origin이 검증된 1회용 프레임 토큰 없이는 제출 거부 + 격리 출처 외 모든 `Origin` 거부 + 계정/IP 단위 속도 제한.
4. **무결성 감사 로그 (Immutable Audit Trail)**: 누가, 언제, 어떤 `jti`와 `purpose`로 민감 폼을 제출했는지(민감 입력 원문은 마스킹/제외) 위변조 방지 로그에 기록.
5. **격리 출처의 제로 서드파티 정책**: `sandbox.example-secure.net` 번들에는 광고·분석·채팅·외부 CDN 스크립트를 단 하나도 포함하지 않습니다.

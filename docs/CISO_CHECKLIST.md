# CISO · 보안 담당자 도입 체크리스트 (ISMS-P · OWASP ASVS · NIST CSF 매핑)

SaaS 서비스에 **교차 출처 격리 프레임(Cross-Origin Isolated Sandbox Frame)** 을 도입하거나 내부 보안 감사를 수행할 때 그대로 활용할 수 있는 점검표입니다.

---

## 1. 적용 대상 자산 식별 (Asset & Scope)
- [ ] **최우선 격리 대상**: 관리자 권한/자산/포인트 변경 폼, B2B/API 시크릿 입력 폼, 결제·정산 계좌 변경, 계정 탈퇴, 민감 고객지원/신고 접수 폼을 식별했다.
- [ ] **로그인 폼 분리 기준 수립**: 비밀번호 관리자·Passkey(`rpId`) 호환성을 위해 로그인/비밀번호 변경은 전용 서브도메인(`auth.example.com`), 그 외 민감 입력 폼은 별도 도메인(`sandbox.example-secure.net`)으로 정책을 구분했다.

## 2. 출처 격리 & HTTP 보안 헤더 점검
- [ ] 격리 프레임이 메인 앱과 **다른 Origin(가급적 별도 eTLD+1)** 에서 서빙된다.
- [ ] 격리 프레임 응답에 `Content-Security-Policy: frame-ancestors https://app.example.com`이 설정되어 외부 사이트 임베딩(클릭재킹)이 차단된다.
- [ ] 격리 프레임 CSP에 `default-src 'none'; script-src 'self'`가 적용되어 있으며 `'unsafe-inline'`, `'unsafe-eval'`, 외부 분석/광고 스크립트가 **전혀 없다**.
- [ ] 부모의 `<iframe sandbox="...">`에 `allow-top-navigation` 및 `allow-popups-to-escape-sandbox`가 **포함되지 않았다**.
- [ ] 격리 프레임 응답에 `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow`가 설정되어 있다.
- [ ] **Fetch Metadata**: 격리 폼 문서는 `Sec-Fetch-Dest: iframe` 이동일 때만, 제출·토큰 발급 API는 `Sec-Fetch-Site: same-origin` `fetch()`일 때만 응답하고, 앱 전체에 리소스 격리 정책(다른 사이트의 POST·`no-cors` 탐지 거절)을 적용했다. PG 리턴 URL·OAuth `form_post` 콜백 같은 외부 POST 진입점은 보고 전용 기간에 찾아 별도 정책을 줬다. ([가이드](FETCH_METADATA_ISOLATION.md))

## 3. 인증 · 토큰 · `postMessage` 보안 점검
- [ ] 메인 세션 JWT/쿠키를 격리 프레임에 넘기지 않고, **5분 이하 단기 · 1회용 · 특정 `purpose` 전용 프레임 토큰**만 발급한다.
- [ ] 부모와 자식 모두 `window.addEventListener('message', ...)`에서 **정확한 `event.origin`과 `event.source`** 를 검증한다 (`targetOrigin: '*'` 사용 금지).
- [ ] 프레임 토큰은 URL 쿼리스트링이 아닌 `postMessage`로 전달하며, 격리 프레임 내 **메모리 변수에만 유지**(`localStorage`/`sessionStorage` 저장 금지)한다.
- [ ] 백엔드 제출 API가 HTTP `Origin` 헤더를 검증하고 `jti`를 1회 소비(Replay 차단, 멀티노드 환경은 Redis `SET NX EX`)한다.
- [ ] 프레임 토큰은 세션 JWT와 **다른 전용 비밀키**로 서명한다. 헤더 `typ` 검사는 세션 JWT가 프레임 토큰으로 쓰이는 방향만 막고, 반대 방향은 세션 검증기가 `typ`·`aud`를 보지 않으면 막지 못한다.
- [ ] 토큰 검증 함수는 기대 `purpose`·`aud` 없이 호출되면 예외를 던지고(fail-closed), 헤더 `typ`까지 확인해 같은 키로 서명된 다른 종류의 토큰을 거부한다.
- [ ] 핸드셰이크 `nonce`를 `crypto.randomUUID()`/`crypto.getRandomValues()`로만 만들며 `Math.random()` 대체 경로가 없다.
- [ ] 제출 완료 시 부모 앱으로 민감 입력값 원문을 되돌려 보내지 않고, 비민감 영수증 ID(`receiptId`)만 반환한다.

## 4. 보완 통제 (Defense-in-Depth)
- [ ] 부모 페이지에 엄격한 CSP와 서브리소스 무결성(SRI)을 적용해 장악된 부모 DOM이 격리 iframe을 가짜 위장 폼으로 바꿔치기하거나 덮어쓰는 공격을 방어한다.
- [ ] 고위험 작업(관리자 자산 조정·권한 상승·계정 삭제)은 프레임 토큰 발급 전 **Passkey(WebAuthn) 또는 MFA 재인증**을 요구한다.
- [ ] 민감 제출 엔드포인트에 계정별·IP별 레이트 리밋과 이상 행위 경보가 적용되어 있다.
- [ ] 모든 제출 이력이 감사 로그에 기록되며, 로그에 비밀번호·API 키·개인정보 원문이 남지 않도록 마스킹된다.

---

## 5. 백엔드 · API · 역직렬화 · SSRF · 호스트 스캐너 방어 점검 (7계층 심층 방어)
- [ ] **Trusted Proxy & Host/Override Header 검증**: 리버스 프록시가 공식 CDN CIDR만 `trusted_proxies`로 신뢰하고 `X-Real-IP`를 매 요청 덮어씌우며, 앱 게이트웨이가 비인가 `Host` 및 `X-Forwarded-Host`(콤마 주입 포함)를 `421`, 라우팅·메서드 오버라이드 헤더(`X-Original-URL`, `X-Rewrite-URL`, `X-Override-URL`, `X-HTTP-Method-Override`, `X-Method-Override`)와 요청 밀수(중복 `Host`, `CL`+`TE` 동시 전송, CRLF/NUL)를 `400`, 비표준 `TRACE`/`TRACK`을 `405`, 헤더 폭탄을 `431`로 거부한다. ([2026 위협 매트릭스](MODERN_2026_THREAT_MATRIX.md))
- [ ] **Strict 3-Segment JWS · RFC 7515 헤더 화이트리스트 & 제어면 인증**: 미유지보수 JWT 라이브러리(`python-jose` 등)를 제거하고 `PyJWT>=2.14.0` 하한선을 강제하며, 5-세그먼트 JWE 폭탄(`CVE-2024-33664`)·`alg: none`·`crit`(`CVE-2026-32597`)·중첩 헤더 폭탄(`CVE-2026-102265`)·`jku`/`jwk`/`x5u` 주입을 사전 차단하고, 제어면 API에 무인증 기본 폴백이 전혀 없다.
- [ ] **서드파티 CDN SRI(SHA-384/512) & 런타임 CVE 하한선**: 모든 정적 외부 CDN `<script>`/`<link>`에 SHA-384/512 `integrity` + `crossorigin="anonymous"`를 적용하고(동적 CDN은 자가 호스팅), 배포 게이트에서 핵심 의존성(`PyJWT`, `h11`, `Starlette`, `urllib3`)의 CVE 패치 최소 버전을 자동 검증한다.
- [ ] **서버 측 JWT `jti` 즉시 폐기 · `__Host-` 쿠키 접두사 & Open Redirect 차단**: 로그아웃 시 서버 측에서 JWT `jti`를 멀티워커/Redis 폐기소에 즉시 등록해 재사용을 `401` 차단하고, HTTPS 쿠키에 `__Host-` 접두사(`Secure`·`HttpOnly`·`Path=/`·`Domain` 미지정)를 적용해 서브도메인 Cookie Tossing을 막으며, 내부 리다이렉트에서 `//`·`\`·외부 스킴·CRLF를 차단한다.
- [ ] **OWASP API4 애플리케이션 계층 DoS 방어**: 스트리밍 본문 상한(`413`)과 함께 Slow-POST 타임아웃(`408`), O(n) 스트리밍 JSON 중첩 깊이 상한(`400`), 쿼리 파라미터 수 상한(HPP `400`), SQL `LIKE` 와일드카드(`%`/`_`/`\`) 이스케이프 및 `429` 응답 `Retry-After` 헤더를 일관 적용한다.
- [ ] **Zero-Pickle (CWE-502)**: 워커·캐시 직렬화에서 `pickle`을 완전히 제거하고 `HMAC-SHA256` 서명 JSON(`hmac.compare_digest` + 원자적 교체)을 사용하며 CI AST 검사로 재도입을 차단한다.
- [ ] **XXE · 5중 아웃바운드 SSRF(IPv6 전환/IMDS 포함) & Standard Webhooks v1 재전송 방어**: 외부 XML은 본문을 읽기 전에 파서로 DOCTYPE 선언을 거부하고(바이트 검색은 UTF-16 문서를 놓침), 웹훅·Web Push 아웃바운드 요청에 `https://`+`443`+도메인 화이트리스트+명시적 IPv4/IPv6 전환·IMDS 차단(`64:ff9b::/96`·`2002::/16`·`2001::/32`·`fd00:ec2::254`·`%eth0`)+소켓 DNS Pinning+`trust_env=False`+`max_redirects=0`+응답 바디 크기 상한을 적용하며, 웹훅 서명은 `Standard Webhooks v1`(`webhook-id`·`webhook-timestamp`·`webhook-signature` ±300초 창 + 논스 중복 거부)로 재전송 공격(CWE-294)을 봉쇄한다. ([standardWebhook.js](../reference/backend-node/standardWebhook.js))
- [ ] **자동 밴·레이트 리밋 키 정규화 & `Sec-CH-UA` 정합성**: 클라이언트 IP를 IP 파서로 정규화(포트·대괄호 제거, `::ffff:` IPv4-mapped와 NAT64 `64:ff9b::/96` 해제, IPv6는 `/48`~`/64` 집계, 해석 불가 값은 센티널 키 하나)하고, IP·서브넷 차단 만료를 각각 판정하며, 추적 테이블에 최대 키 수 상한이 있되 상한 때문에 유효한 차단을 지우지 않는다. 다른 사이트가 보내게 한 요청(`Sec-Fetch-Site: cross-site`)은 거절하되 차단 횟수에 넣지 않고, 내 프록시 주소는 차단하지 않는다. 추가로 `Sec-CH-UA` 내 `HeadlessChrome` 유출 및 `User-Agent`↔`Sec-CH-UA-Platform`/버전 모순을 무오탐 탐지해 주거용 프록시 위장 스크래퍼를 차단한다.
- [ ] **Docker 호스트 포트스캔 함정**: 미사용 미끼 포트(UFW 로깅) + Fail2Ban + `nftables` `input`·`forward` 이중 체인 `drop`(IPv4·IPv6)을 적용하고, 출발지를 위조한 패킷 때문에 차단되면 안 되는 주소(CDN 공식 CIDR, 제휴사, 사무실)를 `ignoreip`로 보호한다.
- [ ] **컨테이너 최소 권한(CIS Docker v1.8.0) & 배포 자동 회귀 게이트**: `read_only: true`, `/tmp` `noexec,nosuid,nodev` `tmpfs`, `cap_drop: ALL`, `no-new-privileges:true`, `pids_limit`, 메모리 상한을 적용하고 배포 직후 `docker inspect` CIS 자동 감사와 보안 헤더·`421`/`403`/`401`/`400` 회귀 테스트를 실행한다. ([컨테이너 하드닝 템플릿](../templates/container-hardening/README.md))
- [ ] **CSP Level 3 · W3C `Reporting-Endpoints` · JSON-LD 탈출 & 클라이언트 Prototype Pollution 방어**: CSP에 `worker-src 'self'`·`manifest-src 'self'`·`media-src 'self'`·`report-to`(가능한 페이지에 `script-src-attr 'none'`, `/admin`에 `frame-ancestors 'none'` + `X-Frame-Options: DENY`)와 HTTPS `Reporting-Endpoints` 수집기(16KB 상한·`+json` 중첩깊이·쿼리 PII 정화)를 적용하고, 모든 인라인 `<script>`/JSON-LD에 `< > & ' U+2028 U+2029` 이스케이프, 클라이언트에 `hasOwn`/`safeAssign`/`safeHref`, `/.well-known/security.txt` RFC 9116 1년 미만 수명 검증을 자동화한다. ([domSanitize.js](../reference/frontend-react/domSanitize.js))
- [ ] **PIPC 제8조 접속기록 완전성 · 72시간 침해통지 대비 & 6대 표준 크로스워크**: 모든 취급자·관리자의 로그인 성공·실패·로그아웃·데이터 내보내기 이력을 **식별자·접속일시·접속지(신뢰 IP)·처리한 정보주체·수행업무**와 함께 기록하고, 점검 주기·방법·사후조치를 내부 관리계획에 정해 지키며(기준 제8조 제2항), 유출 **가능성**만 있어도 72시간 안에 정보주체에게 통지하는 절차를 갖추고([법정 기한표](CISO_PLAYBOOK_BILINGUAL.md#4-15-minute-incident-response-ir--72-hour-pipckisa-checklist)), 공개 폼·데이터셋 내보내기에 실시간 PII/OPSEC 무유출 감사(`audit_text_pii_and_opsec`)를 적용하며, KISA ISMS-P·PIPC·ISO 27001:2022·ASVS v5.0·OWASP·NIST CSF 2.0 크로스워크 증적을 유지한다. ([6대 표준 크로스워크](COMPLIANCE_CROSSWALK_2026.md))
- [ ] **이중 슬래시(`//admin`) 정규화 · RFC 7239 `Forwarded` 방어 & 자동 7계층 레드팀 점검**: 미들웨어에서 연속 슬래시를 단일화해 경로 접두사 우회를 차단하고 `X-Forwarded-Prefix`(`400`)·`Forwarded host=`(`421`)·BadHost(`CVE-2026-48710`)를 봉쇄하며, 매 배포마다 OWASP WSTG 자동 레드팀 스위트(`redteam_audit.py`)를 실행해 보안 회귀를 원천 차단한다. ([redteam_audit.py](../reference/backend-python-fastapi/redteam_audit.py))
- [ ] **엣지 리버스 프록시 헤더 정화 · 다언어(Python/Node/Caddy 2/Nginx) 게이트웨이 패리티 & 30일 IR 플레이북**: Caddy 2·Nginx 엣지 프록시에서 업스트림 전달 전 모든 라우팅·프리픽스·메서드·`Forwarded` 오버라이드 헤더를 제거하고, 이기종 백엔드(Python ASGI / Node.js HTTP·Express)에 동일한 실패-닫힘(Fail-Closed) 게이트웨이와 CI 택소노미 무결성 검증을 적용하며, 15분 초동 대응 및 72시간 PIPC/24시간 KISA 신고 플레이북을 유지한다. ([국영문 CISO 플레이북](CISO_PLAYBOOK_BILINGUAL.md) · [Caddy 2 템플릿](../templates/caddy/Caddyfile.hardened) · [Nginx 템플릿](../templates/nginx/reverse-proxy-hardened.conf) · [securityGateway.js](../reference/backend-node/securityGateway.js))
- [ ] **AI 바이브 코딩 FE 보안 거버넌스 & 커밋 실행자('사람') 책임 정책**: FE 개발 저장소에 마스터 프롬프트([FE_MASTER_PROMPT.md](../templates/vibe-coding/FE_MASTER_PROMPT.md))와 PR 보안 체크리스트([PULL_REQUEST_TEMPLATE.md](../templates/vibe-coding/PULL_REQUEST_TEMPLATE.md))를 적용하고, 추가 보안 처리의 비식별·일반화 상류 PR 절차와 임의 프롬프트로 보안 사안을 미적용·우회한 경우의 커밋 실행자(자연인) 귀책 기준을 사내 개발보안지침·서약서·외주 계약 특약에 편입한다. ([중소기업 FE 바이브 코딩 보안 정책 가이드](FE_VIBE_CODING_SECURITY_POLICY.md))

---

## 6. 주요 컴플라이언스 매핑 참고

| 통제 항목 | KISA ISMS-P 참고 영역 | 개인정보 안전성 확보조치 | OWASP ASVS v5.0 | NIST CSF 2.0 |
|---|---|---|---|---|
| 교차 출처 격리 & CSP | 2.10 시스템 및 서비스 보안관리 | 접근통제 · 악성프로그램 방지 | V3.4 Browser Security Mechanism Headers, V3.5 Browser Origin Separation | PR.PS (Platform Security) |
| 1회용 프레임 토큰 & 제어면 인증 | 2.5 인증 및 권한관리 | 접근권한 관리 · 접속기록 | V9.1 Token source and integrity, V9.2 Token content, V8.3 Operation Level Authorization | PR.AA (Identity & Access) |
| Zero-Pickle(CWE-502) · XXE · SSRF 방어 | 2.8.1 보안 요구사항 정의(안전한 코딩) · 2.10.3 공개서버 보안 | 접근통제 · 시스템 보호 | V1.2 Injection Prevention, V1.5 Safe Deserialization, V13.2 Backend Communication Configuration | PR.DS / PR.PS |
| Passkey Step-Up 재인증 | 2.5.3 사용자 인증 | 안전한 인증수단 적용 | V6.5 General MFA, V6.7 Cryptographic authentication mechanism | PR.AA-03 |
| 감사 로그 · 포트스캔 함정 · 회귀 게이트 | 2.9.4 로그 및 접속기록 관리 · 2.9.5 로그 및 접속기록 점검 · 2.11.3 이상행위 분석 및 모니터링 | 접속기록의 보관 및 점검 | V16.2 General Logging, V16.3 Security Events, V16.4 Log Protection | DE.CM (Continuous Monitoring) |

> *본 매핑은 실무 참고용이며, 실제 인증 심사 시에는 최신 [KISA ISMS-P](https://isms-p.or.kr) 및 [개인정보보호위원회](https://www.pipc.go.kr) 고시 원문을 기준으로 확인하시기 바랍니다.*

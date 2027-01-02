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

## 6. 실제 사고에서 되풀이된 문제 점검

2025~2026년 한국과 해외에서 알려진 사고에서 자주 나온 것만 모았습니다. 괄호 안의 번호를 누르면 [사고 지도](KOREA_INCIDENTS_2025_2026.md)에서 관련 사고와 먼저 할 일을 볼 수 있습니다.

- [ ] **남의 정보**: 계정 두 개로 시험해, A의 주문·이력서·진료 기록 주소가 B에게 열리지 않는다. ([P01](KOREA_INCIDENTS_2025_2026.md#p01))
- [ ] **필요한 항목만**: 서버가 화면에 필요한 항목만 보낸다. 화면에 안 보이는 전화번호나 주소를 함께 보내지 않는다. ([P01](KOREA_INCIDENTS_2025_2026.md#p01))
- [ ] **SQL 삽입**: 화면에서 받은 값을 SQL 문장에 이어 붙이는 코드가 없다. 옛 게시판과 쓰지 않는 페이지도 확인했다. ([P02](KOREA_INCIDENTS_2025_2026.md#p02))
- [ ] **로그인 시도**: 실패를 계정별, 주소별, 사이트 전체로 세고 갑자기 늘면 알림이 온다. ([P03](KOREA_INCIDENTS_2025_2026.md#p03))
- [ ] **관리자 화면**: 아무 곳에서나 열리지 않고, 계정마다 2단계 인증이 켜져 있다. ([P04](KOREA_INCIDENTS_2025_2026.md#p04))
- [ ] **원격접속**: 관리용 포트와 원격 데스크톱이 인터넷에 열려 있지 않다. VPN 장비의 처음 비밀번호를 바꿨고 업데이트를 미루지 않는다. ([P05](KOREA_INCIDENTS_2025_2026.md#p05))
- [ ] **CCTV와 저장장치**: CCTV, 녹화기, 저장장치(NAS), 공유기의 처음 비밀번호를 바꿨고, 관리 화면이 인터넷에서 열리지 않는다. [고치는 순서](../templates/sme-ops/CCTV_AND_DEVICES.md) ([P24](KOREA_INCIDENTS_2025_2026.md#p24))
- [ ] **오래된 서버와 공개 설정**: 쓰지 않는 서버를 껐고, 저장소와 시험 서버가 로그인 없이 열리지 않는다. 홈페이지 폴더에 DB 사본이나 압축 파일이 없다. ([P13](KOREA_INCIDENTS_2025_2026.md#p13), [P14](KOREA_INCIDENTS_2025_2026.md#p14))
- [ ] **AI로 만든 앱**: 손님에게 열기 전에 [점검표](../templates/sme-ops/APP_BEFORE_RELEASE.md)로 데이터베이스의 규칙과 화면 파일에 든 키를 봤다. ([P25](KOREA_INCIDENTS_2025_2026.md#p25))
- [ ] **패키지**: 새로 나온 패키지를 바로 설치하지 않고, 설치할 버전을 잠금 파일로 고정했다. ([P12](KOREA_INCIDENTS_2025_2026.md#p12))
- [ ] **키와 토큰**: 코드와 옛 커밋에 키가 없다. 나온 키는 지우기만 하지 않고 폐기한 뒤 새로 발급했다. ([P06](KOREA_INCIDENTS_2025_2026.md#p06), [P07](KOREA_INCIDENTS_2025_2026.md#p07))
- [ ] **직원 PC와 클라우드 서비스**: 급한 부탁은 아는 번호로 다시 전화해 확인한다. 외부 앱 연결은 관리자만 허용한다. ([P08](KOREA_INCIDENTS_2025_2026.md#p08), [P09](KOREA_INCIDENTS_2025_2026.md#p09))
- [ ] **떠난 사람과 업체**: 퇴사하거나 계약이 끝난 날 계정을 끄고, 그 사람이나 업체가 알던 비밀번호와 키를 바꾼다. ([P10](KOREA_INCIDENTS_2025_2026.md#p10), [P11](KOREA_INCIDENTS_2025_2026.md#p11))
- [ ] **백업**: 사본 하나는 평소 관리자 계정으로 지울 수 없는 곳에 있고, 최근 6개월 안에 실제로 되돌려 봤다. ([P16](KOREA_INCIDENTS_2025_2026.md#p16), [P23](KOREA_INCIDENTS_2025_2026.md#p23))
- [ ] **보관**: 보관 기간이 지난 정보와 법에 근거가 없는 주민등록번호를 지웠다. 남은 것은 암호화했다. ([P17](KOREA_INCIDENTS_2025_2026.md#p17), [P18](KOREA_INCIDENTS_2025_2026.md#p18))
- [ ] **기록**: 접속기록을 서버 밖에도 보낸다. 밤과 주말에도 알림을 받는 사람이 있다. ([P19](KOREA_INCIDENTS_2025_2026.md#p19))
- [ ] **사고 첫 1시간**: 누가 결정하고 어디에 신고하는지 적은 종이가 있다. 서버를 다시 설치하기 전에 증거를 남긴다. ([P20](KOREA_INCIDENTS_2025_2026.md#p20))
- [ ] **공개와 이체**: 파일을 공개하거나 돈을 보내기 전에 다른 사람이 한 번 더 본다. ([P21](KOREA_INCIDENTS_2025_2026.md#p21), [P22](KOREA_INCIDENTS_2025_2026.md#p22))

**해외 사고에서 더 나온 것** ([해외 사고 2025~2026](WORLD_INCIDENTS_2025_2026.md#3-해외-사고에서-배운-것))

- [ ] **바뀐 계좌**: 거래처 계좌가 바뀌면 전부터 알던 번호로 전화해 확인하고, 다른 사람이 승인한 뒤 며칠 기다렸다 보낸다. ([P27](KOREA_INCIDENTS_2025_2026.md#p27))
- [ ] **초기화 부탁**: 비밀번호나 등록된 전화번호를 바꿔 달라는 전화는 끊고 등록된 번호로 다시 건다. 관리자 계정은 두 사람이 확인한다. ([P28](KOREA_INCIDENTS_2025_2026.md#p28))
- [ ] **결제 화면의 스크립트**: 결제 화면에 정해 둔 스크립트만 허용하고, 매일 승인한 목록과 비교한다. ([P29](KOREA_INCIDENTS_2025_2026.md#p29))
- [ ] **AI의 권한과 요금**: AI가 지우거나 보내는 일은 사람이 승인한다. AI와 클라우드의 키마다 금액 상한이 있다. ([P30](KOREA_INCIDENTS_2025_2026.md#p30))
- [ ] **연결한 서비스**: 우리 자료에 연결된 서비스를 모두 적었고, 그 회사가 뚫리면 어디서 끊는지 안다. ([P31](KOREA_INCIDENTS_2025_2026.md#p31))
- [ ] **긴 중단**: 우리 시스템이나 빌려 쓰는 서비스가 몇 주 멈춰도 주문을 받고 월급을 줄 방법을 종이에 적었다. ([P32](KOREA_INCIDENTS_2025_2026.md#p32))
- [ ] **임시 계정과 예외**: 임시 계정과 잠깐 끈 보호 장치마다 끝나는 날과 맡은 사람이 있다. ([P33](KOREA_INCIDENTS_2025_2026.md#p33))
- [ ] **확인 단계**: 2단계 인증을 거치지 않고 송금이나 변경 주소를 바로 불러도 서버가 거절한다. ([P34](KOREA_INCIDENTS_2025_2026.md#p34))
- [ ] **종이와 저장장치**: 버리는 서류와 디스크를 되살릴 수 없게 없애고 기록을 남긴다. ([P35](KOREA_INCIDENTS_2025_2026.md#p35))
- [ ] **우리 회사 사칭**: 우리가 묻지 않는 것을 고객에게 미리 알렸고, 우리 주소로 가짜 메일을 보내지 못하게 막았는지 [도구](../reference/ops-python/mail_domain_check.py)로 봤다. ([P36](KOREA_INCIDENTS_2025_2026.md#p36))
- [ ] **해외 고객**: 고객이 사는 나라와 그 나라의 신고 기한을 안다. ([나라별 신고와 안내](world/RULES.md))

---

## 7. 주요 컴플라이언스 매핑 참고

| 통제 항목 | KISA ISMS-P 참고 영역 | 개인정보 안전성 확보조치 | OWASP ASVS v5.0 | NIST CSF 2.0 |
|---|---|---|---|---|
| 교차 출처 격리 & CSP | 2.10 시스템 및 서비스 보안관리 | 접근통제 · 악성프로그램 방지 | V3.4 Browser Security Mechanism Headers, V3.5 Browser Origin Separation | PR.PS (Platform Security) |
| 1회용 프레임 토큰 & 제어면 인증 | 2.5 인증 및 권한관리 | 접근권한 관리 · 접속기록 | V9.1 Token source and integrity, V9.2 Token content, V8.3 Operation Level Authorization | PR.AA (Identity & Access) |
| Zero-Pickle(CWE-502) · XXE · SSRF 방어 | 2.8.1 보안 요구사항 정의(안전한 코딩) · 2.10.3 공개서버 보안 | 접근통제 · 시스템 보호 | V1.2 Injection Prevention, V1.5 Safe Deserialization, V13.2 Backend Communication Configuration | PR.DS / PR.PS |
| Passkey Step-Up 재인증 | 2.5.3 사용자 인증 | 안전한 인증수단 적용 | V6.5 General MFA, V6.7 Cryptographic authentication mechanism | PR.AA-03 |
| 대량 로그인 시도 · 관리자 2단계 인증 · 서명키 교체 | 2.5.3 사용자 인증 · 2.5.4 비밀번호 관리 · 2.5.5 특수 계정 및 권한 관리 · 2.7.2 암호키 관리 | 접근권한 관리 · 접근통제 | V6.2 Password Security, V6.3 General Authentication Security, V6.5 General MFA, V9.1 Token source and integrity | PR.AA-03 |
| 정보의 주인 확인 · 대량 조회 제한 · 두 사람 승인 | 2.6.3 응용프로그램 접근 · 2.2.2 직무 분리 · 2.11.3 이상행위 분석 및 모니터링 | 접근권한 관리 · 접근통제 | V8.2 General Authorization Design, V2.3 Business Logic Security, V2.4 Anti-automation | PR.AA-05 |
| 저장할 때 암호화 · 업로드 확인 · 공개 전 검사 | 2.7.1 암호정책 적용 · 2.10.3 공개서버 보안 · 2.10.9 악성코드 통제 | 개인정보의 암호화 · 악성프로그램 방지 | V11.3 Encryption Algorithms, V11.4 Hashing and Hash-based Functions, V5.2 File Upload and Content, V5.3 File Storage | PR.DS-01, PR.PS-05 |
| 송금 계좌 변경 확인 · 확인 단계 강제 · 긴급 정지 | 2.2.2 직무 분리 · 2.10.4 전자거래 및 핀테크 보안 · 2.9.2 성능 및 장애관리 | 접근권한 관리 | V2.3 Business Logic Security, V2.4 Anti-automation, V8.3 Operation Level Authorization | PR.AA-05, RS.MI-01 |
| 비밀번호 초기화와 상담 창구의 본인 확인 | 2.5.3 사용자 인증 · 2.5.4 비밀번호 관리 · 2.2.4 인식제고 및 교육훈련 | 접근권한 관리 · 접근통제 | V6.4 Authentication Factor Lifecycle and Recovery | PR.AA-01, PR.AA-02 |
| 백업 · 퇴사자 · 업체 · 보관 기간 월 점검 | 2.2.5 퇴직 및 직무변경 관리 · 2.3.4 외부자 계약 변경 및 만료 시 보안 · 2.9.3 백업 및 복구관리 · 3.4.1 개인정보 파기 | 접근권한 관리 · 개인정보의 파기 | V14.1 Data Protection Documentation, V15.1 Secure Coding and Architecture Documentation | PR.DS-11, GV.SC-10 |
| 감사 로그 · 포트스캔 함정 · 회귀 게이트 | 2.9.4 로그 및 접속기록 관리 · 2.9.5 로그 및 접속기록 점검 · 2.11.3 이상행위 분석 및 모니터링 | 접속기록의 보관 및 점검 | V16.2 General Logging, V16.3 Security Events, V16.4 Log Protection | DE.CM (Continuous Monitoring) |

> *본 매핑은 실무 참고용이며, 실제 인증 심사 시에는 최신 [KISA ISMS-P](https://isms-p.or.kr) 및 [개인정보보호위원회](https://www.pipc.go.kr) 고시 원문을 기준으로 확인하시기 바랍니다.*

# 7계층 SaaS 심층 방어 & 실시간 공격 대응 아키텍처 (7-Layer Defense-in-Depth)

본 문서는 [교차 출처 격리 프레임 아키텍처](./ARCHITECTURE_AND_THREAT_MODEL.md)와 결합해, 현대 클라우드 SaaS 서비스가 매일 직면하는 **자동화 취약점 스캐닝, 대량 스크래핑/L7 DDoS, JWT/인증 우회, 역직렬화(CWE-502), XXE, SSRF/DNS Rebinding, 호스트 포트 스캔**을 투명하고 재현 가능한 7계층 방어 체계로 차단하기 위한 범용 오픈소스 설계 가이드입니다.

> **투명성 원칙 (Security Without Obscurity)**: 시크릿 키·자격증명·내부 인프라는 엄격히 비공개로 유지하되, **방어 설계 기법과 검증 패턴 자체는 투명하게 공개**해 국내외 SaaS 운영자와 보안 엔지니어가 상호 검증·개선할 수 있도록 구성했습니다.

---

## 1. 7계층 심층 방어 아키텍처 (Defense-in-Depth Overview)

```mermaid
flowchart TD
    U["사용자 / 정상 검색·AI 봇 / B2B 클라이언트"] --> L1["Layer 1 · Edge CDN & Trusted Proxy<br/>DDoS 흡수, TLS 1.3, trusted_proxies IP 위조 차단"]
    L1 --> L2["Layer 2 · Host L3/L4 Fake Port Trap<br/>UFW 미끼 포트 로깅 + Fail2Ban + nftables input/forward(Docker) 이중 drop"]
    L2 --> L3["Layer 3 · Pure ASGI / Edge App Gateway<br/>Trusted Host 421, Path Traversal 400, Cross-Site CSRF 403, 스캐너 30분 자동 밴, 512KB 본문 413"]
    L3 --> L4["Layer 4 · 2026 HTTP Security Headers<br/>HSTS, CSP, COOP, 경로별 CORP, Permissions-Policy, Server 배너 제거"]
    L4 --> L5["Layer 5 · Auth · Strict JWS · Control Plane<br/>3-세그먼트 JWS 사전 검증, 더미 bcrypt + 세마포어, HMAC API 키, 제어면 무인증 폴백 제거"]
    L5 --> L6["Layer 6 · App & Data Integrity<br/>Zero-Pickle HMAC-SHA256 JSON(CWE-502), XML DOCTYPE 차단, 5중 SSRF + 소켓 DNS Pinning, PII 필터"]
    L6 --> L7["Layer 7 · Container Least Privilege & CI/CD Gates<br/>cap_drop ALL, no-new-privileges, pids_limit, 배포 전/후 자동 보안 회귀 게이트, 15분 IR 플레이북"]
```

---

## 2. OWASP Top 10:2025 / ASVS v5.0 / CWE 위협 대응 매트릭스

| 위협 분류 | 대표 공격 시나리오 | 권장 방어 기법 | 레퍼런스 구현 |
| :--- | :--- | :--- | :--- |
| **Broken Access Control (A01)** | 제어면/관리자 API 무인증 호출, 쿠키 기반 API CSRF, 경로 탐색(`../`) | 제어면 엄격 인증(무인증 폴백 금지), 쿠키 인증 API 동일 `Origin`/`Sec-Fetch-Site` 검증, 게이트웨이 URI/Traversal(`400`) 차단 | [security_gateway.py](../reference/backend-python-fastapi/security_gateway.py) |
| **Cryptographic & JWT Failures (A04) · 취약 라이브러리 (A03)** | 미유지보수 JWT 라이브러리(`CVE-2024-33663/33664`), 5-파트 JWE 압축 폭탄, `alg: none` | 활성 유지보수 라이브러리(`PyJWT>=2.14.0` 등) + 2KB 상한·엄격 3-세그먼트 JWS 정규식·헤더 `alg` 사전 일치 검증 | `validate_strict_jws_structure()` |
| **Injection · XSS (A05) · XXE (A02)** | SQLi, JSON-LD `</script>` 탈출, 외부 RSS/Atom XXE & Billion Laughs | ORM 파라미터 바인딩, `<`/`>`/`&` 유니코드 이스케이프, XML 5MB 상한 + 본문 파싱 전 DOCTYPE 선언 거부(UTF-16 포함) | `safe_xml_fromstring()` |
| **Insecure Design · DoS (A06)** | 계정 열거, `bcrypt` CPU 플러딩, Chunked 스트리밍 메모리 고갈 | 더미 `bcrypt` 타이밍 균일화 + `BoundedSemaphore` 동시성 제한, IP+`/24` 다중 스로틀, 스트리밍 본문 상한(`413`) | Layer 3 / Layer 5 |
| **Security Misconfiguration (A02)** | Host Header Injection, `/docs`·`/openapi.json` 노출, 컨테이너 과다 권한 | Trusted Host(`421`), 프로덕션 OpenAPI 비활성화, `Server` 헤더 제거, 무정보 `500 error_id`, `cap_drop: ALL` | `SecurityGatewayEvaluator` |
| **Data Integrity / Deserialization (A08 · CWE-502)** | `pickle.load` 원격 코드 실행(RCE), 공유 메모리 캐시 변조 | **코드베이스 전체 `pickle` 완전 제거** → `HMAC-SHA256` 서명 JSON + `hmac.compare_digest` + 원자적 `os.replace()` + CI AST `pickle` 영구 금지 | `SignedJsonStore` |
| **SSRF & DNS Rebinding (A01)** | 클라우드 메타데이터(`169.254.169.254`), 내부망(`127.0.0.1`, `10/8`) 탈취, TOCTOU DNS Rebinding | HTTPS/443 강제 + 공식 도메인 화이트리스트 + 모든 DNS 응답 공인 IP 검증 + **소켓 DNS Pinning** + `allow_redirects=False` | `validate_outbound_https_url()` |
| **Automated Port Scan & L7 Scraping** | `nmap`/`masscan`/`zgrab` 포트 스캔, 취약점 경로 탐색(`/.env`, `/wp-login`) | 호스트 미끼 포트(UFW+Fail2Ban+`nftables` `input`+`forward`) 24h~7d 전 포트 `drop` + L7 스캐너 IP/`/24` 30분 자동 밴 | [templates/host-firewall/](../templates/host-firewall/) |

---

## 3. 핵심 계층별 상세 설계 원칙

### Layer 1 · 신뢰 프록시 검증 (IP Spoofing 원천 차단)
레이트리밋과 자동 밴의 신뢰성은 공격자가 `X-Forwarded-For` / `X-Real-IP` 헤더를 위조해 `127.0.0.1`이나 타 IP로 위장할 수 없다는 전제 위에 섭니다.
1. 리버스 프록시(Caddy / Nginx)에 **공식 CDN(Cloudflare 등) CIDR 대역만 `trusted_proxies`로 등록**하고, 클라이언트 IP는 그 CDN이 직접 덮어쓰는 헤더 **하나**(예: `CF-Connecting-IP`)에서만 읽습니다. 나머지 헤더는 클라이언트가 쓴 값 그대로 들어옵니다.
2. 프록시가 업스트림 앱으로 전달할 때 `X-Real-IP`·`X-Forwarded-For`·`CF-Connecting-IP`를 **프록시가 검증한 실제 클라이언트 IP로 매 요청 덮어씌워** 위조 헤더를 폐기합니다.
3. 앱·DB 컨테이너는 호스트에 공개 포트(`ports:`)를 바인딩하지 않고 격리된 내부 브리지 네트워크에만 연결합니다.

### Layer 2 · Docker 호스트용 포트스캔 함정 (Fake Port Trap · `input` + `forward` 이중 체인)
Docker를 사용하는 Linux 서버에서 흔히 놓치는 함정은 **Docker가 `FORWARD` 체인을 통해 호스트 공개 포트(`80`/`443`)로 패킷을 직통 라우팅하므로, 일반 Fail2Ban의 `input` 체인 차단만으로는 컨테이너 웹 포트가 막히지 않는다**는 점입니다.

1. **미사용 미끼 포트 지정**: 실제 서비스가 바인딩되지 않은 대표 스캔 표적 포트(예: `3000/tcp`, `8000/tcp`)를 UFW `deny in on eth0 log`로 차단+커널 로깅합니다.
2. **정밀 `SYN` 필터**: 외부 인터페이스(`IN=eth0`) + `PROTO=TCP` + 미끼 포트 + 신규 연결(`SYN`)만 매칭해 종료 패킷(`RST`/`FIN`) 및 Docker 내부 트래픽 오탐을 원천 방지합니다.
3. **`nftables` 이중 훅 전 포트 `drop`**: 10분 내 2회 탐지 시 `f2b-chain`(`hook input`)과 `f2b-forward`(`hook forward`)가 함께 쓰는 주소 세트(IPv4·IPv6 각각)에 등록해 **SSH(`22`)와 Docker 웹(`80`/`443`, HTTP/3의 `443/udp` 포함)을 모두 24시간~최대 7일(재범 시 2배 가중) `drop`** 합니다.
4. **CDN/사설망 영구 예외(`ignoreip`)**: 루프백, RFC1918 사설망/Docker 브리지, 그리고 **CDN 공식 IPv4/IPv6 CIDR 전체**를 반드시 `ignoreip`에 등록해 정상 프록시 트래픽 오차단을 방지합니다.
5. **한계 (출발지 위조)**: SYN 패킷은 응답이 필요 없어 출발지 IP를 위조할 수 있습니다. 공격자가 고객사나 제휴 서비스의 IP로 패킷 2개만 보내도 그 IP가 차단되므로, 차단되면 안 되는 주소는 모두 `ignoreip`에 넣습니다.

> 바로 적용 가능한 템플릿은 [templates/host-firewall/](../templates/host-firewall/)를 참고하세요.

### Layer 3 · 단일 Pure ASGI / 엣지 게이트웨이
애플리케이션 라우터와 DB 연결 풀에 도달하기 전에 단일 경량 게이트웨이에서 아래 순서로 즉시 차단합니다:
1. **Trusted Host & Unkeyed Override Header 차단 (`421` / `400`)**: 허용 도메인 목록 외 `Host` 및 `X-Forwarded-Host`(콤마 다중 값 포함)는 즉시 `421`, `Host`가 없는 요청은 `400`으로 거부하고, 캐시 포이즈닝·ACL 우회에 악용되는 `X-Original-URL`·`X-Rewrite-URL`·`X-Override-URL`은 `400`으로 즉시 차단합니다. (상세: [2025–2026 최신 위협 매트릭스](./MODERN_2026_THREAT_MATRIX.md))
2. **URI / Path Traversal / Null-byte (`400 Bad Request`)**: 과도한 경로/쿼리 길이, `\x00`, `../`, `%2e%2e`, `%252e`, `\` 즉시 차단.
3. **Cross-Site CSRF / Origin Guard (`403 Forbidden`)**: 상태 변경 메서드(`POST`/`PUT`/`PATCH`/`DELETE`)의 비인가 `Origin` 또는 `/api/*` 대상 `Sec-Fetch-Site: cross-site` 차단. (CORS 개방 B2B API 경로라 하더라도 **쿠키 기반 인증을 허용하는 제어면 엔드포인트는 반드시 자체 `Origin`/`Sec-Fetch-Site` 검증**을 강제해야 합니다.)
4. **익스플로잇 스캐너 30분 자동 밴**: `/.env`, `/.git`, `/.aws`, `/.kube`, `/wp-admin`, `/actuator`, `/graphql`, `/swagger`, `/debug/pprof`, `*.php`, `*.bak`, `*.sql` 등 탐지 시 단일 IP(5회/10분) 또는 `/24` 서브넷(15회/10분)을 30분 자동 격리.
5. **스트리밍 본문 크기 제한 (`413 Payload Too Large`)**: `Content-Length` 헤더뿐 아니라 `Transfer-Encoding: chunked` 실제 누적 바이트를 함께 감시해 메모리 고갈 DoS 차단.

> **구현 함정 — 레퍼런스 코드 리뷰에서 실제로 발견해 고친 것들** (회귀 테스트: [test_security_gateway.py](../reference/backend-python-fastapi/test_security_gateway.py))
> - **IP 키는 문자열 분할이 아니라 IP 파서로 만드세요.** 듀얼 스택(`[::]`) 리스너는 IPv4 클라이언트를 `::ffff:203.0.113.7` 형태로 넘깁니다. `:` 기준 분할로 서브넷 키를 만들면 모든 IPv4 사용자가 `::ffff` 한 키로 묶여, 기본 설정에서 **10분 안에 스캐너 IP 4개만 걸려도 전체 IPv4 사용자가 30분간 차단**됩니다(스스로 일으키는 DoS). `::ffff:`를 풀고 IPv4는 `/24`, IPv6는 `/48`~`/64`로 정규화해 집계합니다. 같은 `/48`인데 `::` 압축 위치 때문에 문자열이 달라지는 문제도 파서가 함께 해결합니다. 파서에 넘기기 전에 프록시가 붙인 포트(`203.0.113.7:51234`)와 대괄호(`[2001:db8::1]:443`)를 떼고, 무상태 IPv4→IPv6 변환기(NAT64 `64:ff9b::/96`) 뒤라면 안에 든 IPv4로 풉니다. 그러지 않으면 연결마다 키가 달라져 영영 차단되지 않거나, 모든 IPv4 사용자가 `/48` 하나로 묶입니다. IP로 해석되지 않는 값은 원문 그대로 키로 쓰지 말고 센티널 키 하나로 모으세요. 위조된 `203.0.113.0/24` 같은 값이 그 서브넷의 키와 같아져 대역 전체를 차단할 수 있습니다.
> - **IP 차단과 서브넷 차단의 만료는 따로 판정하세요.** `bans[ip] or bans[subnet]`처럼 하나만 읽고 둘 다 지우면, 먼저 만료된 IP 차단이 아직 유효한 서브넷 차단까지 풀어 버립니다.
> - **추적 테이블에 상한을 두세요 (CWE-770).** IPv6 `/64` 하나에 2⁶⁴개 주소가 있어, IP별 카운터를 무제한 저장하면 주소를 바꿔 가며 메모리를 고갈시킬 수 있습니다. 오래된 키부터 정리하고 최대 키 수를 제한합니다. 단, **아직 유효한 차단은 상한 때문에 지우면 안 됩니다.** 오래된 차단부터 밀어내면, 상한보다 많은 네트워크를 일부러 차단당하는 것만으로 앞선 차단을 풀 수 있습니다(IPv6 `/48`은 값싸게 구할 수 있음). 카운터는 밀어내도 되지만 차단 표가 가득 차면 새 차단을 거절하고, 거절 횟수(`ban_overflows`)를 경보로 올린 뒤 엣지(WAF·방화벽)에서 대역 단위로 막습니다.
> - **경로 탐색 검사는 원문 경로(ASGI `raw_path`)를 디코딩한 뒤 세그먼트 단위로 하세요.** 원문 정규식만으로는 `..%2f`, `.%2e/`, `%2e./`, 끝의 `/..`를 놓칩니다. Servlet 컨테이너가 `..`로 정규화하는 `..;/`와, 디코딩하는 프록시를 지나며 쿼리·프래그먼트 구분자로 바뀌는 `..%3F`·`..%23`도 함께 막습니다. **단, 이것은 트레이드오프입니다.** 브라우저는 `..`·`%2e` 표기의 dot-segment를 보내기 전에 해석하지만(WHATWG URL Standard), `'/search/' + encodeURIComponent('../x')`처럼 경로 세그먼트 안에 든 `..%2F`는 정상 페이지도 보냅니다. 앞단 프록시나 백엔드가 `%2F`를 먼저 디코딩하면 경로 탐색이 되므로 레퍼런스의 기본값은 차단입니다. 참고로 [Spring Security `StrictHttpFirewall`](https://docs.spring.io/spring-security/reference/api/java/org/springframework/security/web/firewall/StrictHttpFirewall.html)은 기본값으로 인코딩된 슬래시·세미콜론·백슬래시·인코딩된 `%`가 든 URL을 모두 거절합니다. 그런 값을 경로에 꼭 실어야 한다면 쿼리스트링으로 옮기세요. 앞단에서 구분자를 디코딩하지 않는 것이 확실할 때만 `path_decode_delimiters=False`를 씁니다.
> - **`Host`는 앞부분만이 아니라 값 전체를 검사하세요.** 첫 `:` 앞만 비교하면 `app.example.com:@evil.example`이 통과하고, 이 값으로 만든 비밀번호 재설정 링크는 `evil.example`로 연결됩니다. `이름` 또는 `이름:포트`와 전체가 일치할 때만 허용하고, `X-Forwarded-Host`와 `Forwarded`에도 같은 규칙을 적용합니다.
> - **경로 접두사는 세그먼트 단위로 비교하세요.** `startswith("/api/v1")`로 CSRF 검사를 면제하면 `/api/v10/transfer`와 `/api/v1-internal/…`까지 면제됩니다. 스캐너 규칙도 마찬가지입니다. `/graphql`이라는 글자만 찾으면 `/blog/graphql-vs-rest`를 읽던 방문자가 차단됩니다. 직접 운영하는 경로(`/graphql`, `/mcp` 등)는 규칙에서 빼세요.
> - **다른 사이트가 보내게 한 요청은 차단 횟수에 넣지 마세요.** 아무 웹페이지나 `<img src="https://app.example.com/.env">`를 여러 개 넣으면, 그 페이지를 본 사람이 내 서비스에서 30분간 차단됩니다. `Sec-Fetch-Site: cross-site` 요청은 `403`으로 거절하되 횟수에는 넣지 않습니다.
> - **`X-Real-IP`는 내 프록시가 보낸 연결에서만 믿고, 프록시 자신은 절대 차단하지 마세요.** 모든 연결에서 믿으면 공격자가 남의 IP를 차단시키거나 자기 차단을 피합니다. 반대로 프록시 주소를 차단하면 그 뒤의 사용자 전체가 막힙니다. 앱이 Unix 소켓으로 요청을 받으면 클라이언트 주소가 아예 비어 있어 모두 한 키로 묶이므로, 주소 없는 요청도 차단 횟수에 넣지 않습니다. (Node: `trustedProxies`, Uvicorn: `FORWARDED_ALLOW_IPS`)
> - **요청 헤더에 쓰는 정규식은 아주 긴 입력으로도 시험하세요 (CWE-1333).** 끝의 `/`를 지우는 `/\/+$/`는 `/`가 나올 때마다 다시 시도하므로 길이의 제곱만큼 걸립니다. 15 KB짜리 `Origin`이나 `Sec-CH-UA-Platform` 헤더 하나가 Node 이벤트 루프를 0.2초 멈췄고, 초당 대여섯 요청이면 서버 전체가 멈춥니다. 앞에 `(?<!\/)`를 붙여 연속된 `/`의 첫 글자에서만 시도하게 하면 해결됩니다.

### Layer 4 · 2026 HTTP 보안 헤더 & 경로별 CORP 차등 정책
정상(`200`)뿐 아니라 조기 차단(`400`/`403`/`421`/`429`)과 서버 오류(`500`) 응답까지 빠짐없이 보안 헤더를 주입하고 `Server` 배너를 제거합니다:
- `Strict-Transport-Security: max-age=31536000; includeSubDomains`
  - `preload`는 일부러 뺐습니다. 브라우저 내장 HTTPS 전용 목록의 관리 주체가 [기본값으로 넣지 말라고 권고](https://hstspreload.org/#opt-in)합니다. 이 지시어가 있으면 누구나 내 도메인을 목록에 신청할 수 있고, 등록되면 모든 서브도메인이 HTTPS로 동작해야 하며, 빠지는 데 몇 달이 걸립니다. 이미 등록돼 있고 유지하려면 직접 추가하세요.
- `Content-Security-Policy`: `object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'; upgrade-insecure-requests`
- `Cross-Origin-Opener-Policy: same-origin-allow-popups` (OAuth 팝업 호환 시) 또는 `same-origin`
- **경로별 `Cross-Origin-Resource-Policy (CORP)`**:
  - `/admin`, `/api/admin/*`, `/api/auth/*`: `same-origin` + `Cache-Control: no-store, private` + `X-Robots-Tag: noindex, nofollow, noarchive`
  - 일반 HTML 페이지: `same-site`
  - `/og/*`, `/static/*`, 공개 CORS API: `cross-origin`
- **COOP·CORP는 한 번만 보내세요.** Nginx `add_header`는 앱이 보낸 헤더를 바꾸지 않고 하나를 더 붙이는데, 이 두 헤더는 두 번 오면 브라우저가 무시합니다(Chrome 159에서 확인). [Nginx 템플릿](../templates/nginx/reverse-proxy-hardened.conf)은 앱이 보내지 않았을 때만 붙입니다.
- `X-Permitted-Cross-Domain-Policies: none`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, 확장 `Permissions-Policy`

### Layer 5 · 인증 · 엄격 JWS · 제어면 최소 권한
1. **엄격 3-세그먼트 JWS 사전 검증**: 서명 검증 라이브러리 호출 전에 ① 토큰 길이 상한(2,048B), ② `header.payload.signature` 3-세그먼트 Base64URL 정규식(5-세그먼트 JWE 압축 폭탄 `CVE-2024-33664` 즉시 폐기), ③ 디코딩된 헤더 `alg`가 기대 알고리즘(`HS256` 등)과 정확히 일치하는지 사전 확인합니다.
2. **토큰 컨퓨전(Token Confusion) 차단**: `iss`, `typ`, `purpose`, `jti` 클레임을 분리해 초대/프레임/임대 같은 특수 목적 토큰으로 일반 로그인 API 인증을 시도하는 교차 오용을 차단합니다.
3. **제어면 무인증 폴백 절대 금지**: Kill-Switch·정책 변경·웹훅 설정·내부 통계 API는 어떠한 경우에도 "기본 컨텍스트" 무인증 폴백을 두지 않으며, `GET` 엔드포인트는 절대 상태를 변경하거나 메일/웹훅을 발송하지 않도록 순수 읽기 전용으로 고정합니다.
4. **타이밍 공격 & CPU DoS 방어**: 미가입 이메일 로그인에도 더미 `bcrypt` 비교를 동일 수행하고, `BoundedSemaphore`로 동시 해싱 워커 수를 제한해 로그인 플러딩으로 인한 전체 장애를 방지합니다.
5. **폐기 목록(`jti`)은 읽지 못하면 오류로 처리**: 손상되거나 서명이 맞지 않는 목록을 "폐기된 토큰 없음"으로 읽으면 로그아웃한 토큰이 모두 되살아납니다. 요청을 거절하고(`503`) 경보를 올립니다. 여러 워커가 같은 파일을 쓴다면 프로세스 간 잠금 안에서 다시 읽고 써야 다른 워커의 로그아웃을 덮어쓰지 않습니다.

### Layer 6 · Zero-Pickle (CWE-502), XXE, 5중 SSRF + DNS Pinning
1. **CWE-502 완전 종결 (`SignedJsonStore`)**: 워커·앱 간 공유 메모리(`/dev/shm`)나 캐시 파일에 `pickle`을 일절 사용하지 않습니다. 대신 명시적 타입 태깅 JSON 본문에 `HMAC-SHA256(secret, domain_prefix + body)` 서명을 붙여 임시 파일 작성 후 `os.replace()`로 원자 교체하고, 읽기 전 `hmac.compare_digest()` 통과 시에만 역직렬화합니다.
2. **외부 XML/RSS 파서 보호**: `ET.fromstring()` 진입 전 바이트 상한(예: 5MB)을 적용하고, XML 파서로 머리 부분만 먼저 읽어 DOCTYPE 선언이 있으면 거부합니다. 바이트에서 `<!DOCTYPE` 글자를 찾는 방식은 같은 문서를 UTF-16으로 보내면 놓치고, CDATA나 주석에 그 글자가 든 정상 문서는 거부합니다.
3. **아웃바운드 웹훅·Web Push 5중 SSRF 방어**:
   - ① `https://` + 기본 포트 `443` + 자격증명(`user:pass@`) 금지
   - ② 공식 허용 호스트 화이트리스트 일치
   - ③ DNS 조회된 **모든** A/AAAA 레코드가 RFC1918·루프백·링크로컬(`169.254.169.254`)·CGNAT(`100.64/10`)·IPv6 ULA·IPv4-mapped IPv6(`::ffff:127.0.0.1`)가 아닌 **엄격 공인 IP**인지 확인
   - ④ 검증된 `(host -> pinned_ip)`를 소켓 레벨에 고정(**DNS Pinning**)해 TOCTOU DNS Rebinding 차단
   - ⑤ `allow_redirects=False` 강제 (302 리다이렉트를 이용한 내부망 우회 차단)
   - **접미사 허용 목록은 라벨 경계(`.`)에서만 일치시키세요**: `host.endswith("example.com")`은 누구나 등록할 수 있는 `evilexample.com`도 통과시킵니다. 접미사 앞에 `.`을 붙여 비교하고, 최상위(apex) 도메인은 정확 일치 목록으로 따로 허용합니다. 허용 목록을 켤지는 **목록을 넘겼는지**로 정하세요. 정규화한 결과가 비었는지로 정하면 `"."`나 공백 항목, 환경 변수가 없을 때 `"".split(",")`이 만드는 `[""]` 하나가 허용 목록 전체를 꺼 버립니다(fail-open). 빈 항목은 설정 오류로 보고 거절합니다.
   - **IP 판정은 런타임 패치 수준에 달려 있습니다**: Python `ipaddress`는 CVE-2024-4032 수정 전까지 6to4(`2002::/16`) 같은 IPv6 전환 대역을 공인 주소로 판정했습니다. 레퍼런스 테스트 `test_transition_addresses_embedding_private_ipv4_rejected`는 패치되지 않은 인터프리터에서 실패하므로 배포 런타임 점검용으로도 쓸 수 있습니다.

### Layer 7 · 컨테이너 최소 권한 & 배포 자동 보안 회귀 게이트
- **컨테이너 하드닝**: `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `pids_limit: 256`, 읽기 전용 루트 또는 최소 쓰기 볼륨, 비권한 환경변수 파일(`chmod 600 .env`).
- **Pre-Deploy 자동 게이트**:
  - 전체 소스 AST 검사로 금지 API(`import pickle`, `eval` 등) 재도입 시 즉시 빌드 중단
  - 프라이버시/OPSEC 스캐너로 공개 자산·JSON 데이터셋 내 PII(이메일·전화번호·주민번호·IPv4) 및 내부 식별자 0건 검증
- **Post-Deploy 라이브 보안 회귀 게이트**:
  - 배포 직후 자동으로 ① 보안 헤더(`HSTS`, `CSP`, `CORP`, `Server` 미노출), ② 스푸핑 `Host` → `421`, ③ 외부 `Origin` `POST` → `403`, ④ 비인증 제어면 API → `401`, ⑤ 메타데이터 SSRF URL → `400`을 실측 통과해야 롤아웃을 완료 처리합니다.

---

## 4. 15분 침해 사고 초동 대응(IR) 플레이북 (요약)

| 사고 유형 | 0–3분 (즉시 봉쇄) | 3–8분 (원인·범위 확인) | 8–15분 (복구·영구 방어) |
| :--- | :--- | :--- | :--- |
| **시크릿 / API 키 유출 의심** | 마스터 서명 키(`SECRET_KEY`) 즉시 회전(전 세션 무효화) + 유출 의심 외부 키 재발급 | 해당 B2B/서비스 API 키 즉시 정지·회전 + 최근 24h 인증/API 감사 로그 대조 | 새 자격증명 반영 후 무중단 재배포 + 비정상 접근 IP/계정 차단 |
| **대규모 L7 DDoS / 분산 스크래퍼** | Edge CDN Under Attack Mode 또는 공격 ASN/국가 대상 Managed Challenge 활성화 | L7 게이트웨이 차단 통계에서 급증 `/24` 서브넷·UA 패턴·표적 경로 식별 | 반복 악성 대역 WAF/게이트웨이 차단 규칙 반영 및 모니터링 |
| **계정 탈취 / 비정상 관리자 접근** | 의심 계정 즉시 차단(`is_blocked=true`) + 전역 세션 키 회전 | 관리자 MFA/Passkey 활동 점검 + 최근 7일 보안 이벤트·프록시 로그 보존 | 권한 감사·비밀번호/패스키 재등록 + 탐지 규칙 고도화 |

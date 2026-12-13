# 2026 6-Framework SaaS Compliance Crosswalk (KISA ISMS-P · PIPC · ISO 27001:2022 · OWASP ASVS v5.0 · OWASP Top 10 · NIST CSF 2.0)

> **실증 심사(Evidence-Based Audit) 시대를 위한 7계층 보안 통제 6대 표준 매핑 가이드**
>
> 2025–2026년 **KISA ISMS-P 인증기준**과 **개인정보보호위원회(PIPC) 「개인정보의 안전성 확보조치 기준」 개정 고시(2025.10.31 시행)**는 문서 중심의 형식 심사를 벗어나 **실제 운영 시스템의 기술적 구현, 접속기록 완전성(로그인·로그아웃·실패·다운로드), 72시간 침해 통지 증적, 자동 회귀 검증**을 요구합니다.
> 본 문서는 7계층 심층 방어 아키텍처의 각 통제를 국내외 6대 핵심 표준에 1:1 교차 매핑해 CISO·보안팀·개발팀이 단 한 번의 구현으로 복수 인증과 감사를 동시에 충족하도록 돕습니다.

---

## 1. 7계층 방어 ↔ 6대 컴플라이언스 표준 마스터 크로스워크

| 방어 계층 | 대표 기술 통제 (Reference Implementation) | KISA ISMS-P | PIPC 안전성 확보조치 기준 | ISO/IEC 27001:2022 Annex A | OWASP ASVS v5.0 | OWASP Top 10 (2025/2026) | NIST CSF 2.0 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **L1 · Edge CDN & Trusted Proxy** | 공식 CDN CIDR `trusted_proxies`, 업스트림 IP 강제 덮어쓰기, TLS 1.3 + HSTS Preload | 2.6.1 네트워크 접근통제 · 2.7.1 암호정책 | 제6조(접근통제) · 제7조(전송구간 암호화) | `A.8.20` Networks security · `A.8.24` Use of cryptography | `V12.1`, `V13.1` (L1) | A01, A02 | `PR.IR-01`, `PR.DS-02` |
| **L2 · Host Firewall & Container Isolation** | SSH 공개키 전용, `.env 0600`, Docker `nftables` `input`+`forward` 포트스캔 함정, CIS Docker v1.7 (`read_only`, `/tmp noexec`, `cap_drop: ALL`, `pids_limit`) | 2.5.4 서버 접근통제 · 2.6.1 침입차단 · 2.10.1 시스템 보안 | 제5조(접근권한) · 제6조(침입차단·탐지) | `A.8.9` Configuration mgmt · `A.8.16` Monitoring · `A.8.20` | `V13.3`, `V13.4` (L2–L3) | A02, A07 | `PR.AA-01`, `PR.PS-01`, `DE.CM-01` |
| **L3 · Pure ASGI Gateway & Anti-Abuse** | 원시 헤더 요청 밀수(중복 Host/CL.TE/CRLF/NUL `400`), 헤더 폭탄(`431`), Host/XFH(`421`), 다중 디코딩 경로 탐색(`400`), 메서드 오버라이드(`400`)/XST(`405`), `Sec-CH-UA` 정합성, Slow-POST(`408`)/JSON 깊이(`400`)/HPP(`400`) | 2.10.2 가용성 보호 · 2.10.4 입력 데이터 검증 | 제6조(비정상 접속·스크래핑 차단) | `A.8.21` Security of network services · `A.8.26` Application security | `V4.1`, `V15.2` (L2–L3) | A01, A04, API4 | `PR.IR-03`, `PR.PS-05`, `DE.CM-01` |
| **L4 · HTTP Headers, Sandbox Frame & DOM** | 교차 출처 격리 `sandbox` iframe, `Fetch Metadata`(`Sec-Fetch-*` + `Vary`), CSP3(`worker/manifest/media-src`, `script-src-attr 'none'`, `/admin` `DENY` + `frame-ancestors 'none'`), `Reporting-Endpoints`, CDN SHA-512 SRI, `__Host-` 쿠키, RFC 8259 `serialize_script_json`, 클라이언트 Prototype Pollution(`hasOwn`/`safeAssign`/`safeHref`) | 2.10.4 시큐어 코딩(XSS/CSRF) · 2.5.3 세션 보호 | 제6조(접근통제) · 제9조(악성프로그램 방지) | `A.8.26` Application security · `A.8.28` Secure coding | `V1.2`, `V3.2`–`V3.6` (L1–L3) | A01, A02, A05, A08 | `PR.PS-01`, `PR.DS-06`, `DE.CM-09` |
| **L5 · Auth, Strict JWS & Control Plane** | `PyJWT>=2.14.0` + 3-세그먼트 JWS·RFC 7515 헤더 화이트리스트(`crit`/중첩 폭탄 차단), 서버 측 `jti` 즉시 폐기소, 1회용 프레임 토큰, 더미 `bcrypt` 타이밍 방어 + 세마포어, OAuth `iss`/`sub` 고정, 제어면 무인증 폴백 제거 | 2.5.3 사용자 인증·토큰 관리 · 2.5.4 권한 통제 | 제5조(최소 권한·이력 3년) · 제6조(인증 실패 제한) · 제7조(토큰 전송 암호화) | `A.5.15` Access control · `A.8.5` Secure authentication | `V6.2`, `V7.4`, `V8.3`, `V9.1`–`V9.2` (L2–L3) | A01, A07 | `PR.AA-01`, `PR.AA-03` |
| **L6 · Data Integrity, SSRF, Webhooks & PII** | Zero-Pickle(`CWE-502`) HMAC 서명 JSON, 5중 아웃바운드 SSRF(NAT64/6to4/Teredo/`fd00:ec2::254` 명시 차단 + 소켓 DNS Pinning + `trust_env=False` + `max_redirects=0`), Standard Webhooks v1(타임스탬프·논스 재전송 방지), XXE 차단, SQL 바인딩+`LIKE` 와일드카드 이스케이프, 실시간 PII 필터 & PIPC 제8조 접속기록 | 2.7.1 암호·무결성 · 2.9.4 접속기록 · 2.10.4 SSRF/XXE/SQLi · 3.1 개인정보 보호 | 제7조(암호화) · 제8조(접속기록: 로그인·실패·로그아웃·다운로드) · 가명/비식별 보호 | `A.8.11` Data masking · `A.8.15` Logging · `A.8.24` · `A.8.28` | `V1.2`, `V1.5`, `V13.2`, `V14.2`, `V16.2` (L1–L3) | A01, A02, A05, A08, A09 | `PR.DS-01`, `PR.DS-10`, `DE.CM-09` |
| **L7 · DevSecOps Gates, Supply Chain & IR** | CI Zero-Pickle AST · 시크릿/OPSEC Zero-Leak 스캐너, 런타임 CVE 최소 버전 하한 게이트(`importlib.metadata`), 배포 후 라이브 회귀 게이트, RFC 9116 `<1년` `security.txt`, 15분 침해대응(IR) & 72시간 유출 통지 플레이북 | 1.1 관리체계 · 2.10.5 취약점 점검 · 2.11.2 침해사고 대응 | 제4조(내부관리계획 연 1회 점검) · 제8조(월 1회 이상 접속기록 점검) · 법 제34조(72시간 침해 통지·신고) | `A.5.24` Incident planning · `A.8.8` Technical vulnerabilities · `A.8.9` | `V15.1`, `V16.3`–`V16.5` (L2–L3) | A03, A05, A09 | `GV.OC-03`, `GV.SC-07`, `RS.MA-01`, `RS.CO-03` |

---

## 2. PIPC 「개인정보의 안전성 확보조치 기준」 제8조 & 72시간 침해 통지 실무 체크리스트

개정 개인정보보호법(법 제34조) 및 2025년 10월 31일 시행된 안전성 확보조치 기준에 따라, 사고 발생 후 **72시간 이내**에 유출 경위·영향 범위·피해 항목을 입증하려면 평소 아래 기술 통제가 자동 기록되어야 합니다.

1. **필수 접속기록 항목 (제8조)**:
   - 기록 주체: 내부 관리자뿐 아니라 플랫폼 입점사·외부 B2B 파트너 등 **개인정보처리시스템에 접속한 모든 취급자(정보주체 제외)**.
   - 필수 이벤트: **로그인 성공, 로그인 실패(무차별 대입 탐지), 로그아웃(JWT `jti` 폐기 시각 포함), 권한 변경·말소(3년 보관), 대량 조회 및 데이터셋 내보내기(Export/Download)**.
   - 필수 필드: 계정(마스킹된 식별자 또는 내부 ID), 접속 일시(UTC/KST), 신뢰 프록시가 검증한 실제 클라이언트 IP, 수행 업무(URI/메서드/내보내기 건수).
2. **접속기록 위·변조 방지 및 정기 점검**:
   - 애플리케이션 로그와 DB 감사 테이블을 분리 보관하고, 공유 메모리/캐시 파일은 `SignedJsonStore`(HMAC-SHA256)로 무결성 보호.
   - **월 1회 이상** 운영 담당과 독립된 주체(또는 자동 감사 리포트)가 비정상 대량 다운로드·반복 인증 실패·심야 관리자 접속을 점검.
3. **실시간 PII · OPSEC 무유출 자동 게이트**:
   - 공개 UGC·제안 폼·데이터셋 내보내기 파이프라인에 `audit_text_pii_and_opsec()`([security_gateway.py](../reference/backend-python-fastapi/security_gateway.py))를 편입해 휴대전화번호(`01x`), 주민·외국인등록번호(`[1-8]`), 16자리 신용카드번호, 이메일, API 키/개인키, 운영자 개인 식별자 유출을 배포 전·런타임 양단에서 차단.
4. **기계 판독형 GRC / AI 적재 (`JSONL`)**:
   - [SAAS_SECURITY_CONTROLS_OPEN_TAXONOMY.json](./SAAS_SECURITY_CONTROLS_OPEN_TAXONOMY.json)의 통제 항목을 `export_controls_jsonl()`로 NDJSON 변환하면 사내 GRC 도구, SIEM 대시보드, 감사 증적 RAG 파이프라인에 즉시 연동할 수 있습니다.

---

> *본 크로스워크는 최신 실무 기준을 정리한 오픈소스 가이드이며, 실제 법정 인증 심사 및 법률 판단 시에는 KISA ISMS-P 공식 고시와 개인정보보호위원회 최신 안내서 원문을 함께 확인하시기 바랍니다.*

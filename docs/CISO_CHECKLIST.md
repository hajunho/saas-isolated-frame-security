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

## 3. 인증 · 토큰 · `postMessage` 보안 점검
- [ ] 메인 세션 JWT/쿠키를 격리 프레임에 넘기지 않고, **5분 이하 단기 · 1회용 · 특정 `purpose` 전용 프레임 토큰**만 발급한다.
- [ ] 부모와 자식 모두 `window.addEventListener('message', ...)`에서 **정확한 `event.origin`과 `event.source`** 를 검증한다 (`targetOrigin: '*'` 사용 금지).
- [ ] 프레임 토큰은 URL 쿼리스트링이 아닌 `postMessage`로 전달하며, 격리 프레임 내 **메모리 변수에만 유지**(`localStorage`/`sessionStorage` 저장 금지)한다.
- [ ] 백엔드 제출 API가 HTTP `Origin` 헤더를 검증하고 `jti`를 1회 소비(Replay 차단, 멀티노드 환경은 Redis `SET NX EX`)한다.
- [ ] 제출 완료 시 부모 앱으로 민감 입력값 원문을 되돌려 보내지 않고, 비민감 영수증 ID(`receiptId`)만 반환한다.

## 4. 보완 통제 (Defense-in-Depth)
- [ ] 부모 페이지에 엄격한 CSP와 서브리소스 무결성(SRI)을 적용해 장악된 부모 DOM이 격리 iframe을 가짜 위장 폼으로 바꿔치기하거나 덮어쓰는 공격을 방어한다.
- [ ] 고위험 작업(관리자 자산 조정·권한 상승·계정 삭제)은 프레임 토큰 발급 전 **Passkey(WebAuthn) 또는 MFA 재인증**을 요구한다.
- [ ] 민감 제출 엔드포인트에 계정별·IP별 레이트 리밋과 이상 행위 경보가 적용되어 있다.
- [ ] 모든 제출 이력이 감사 로그에 기록되며, 로그에 비밀번호·API 키·개인정보 원문이 남지 않도록 마스킹된다.

---

## 5. 주요 컴플라이언스 매핑 참고

| 통제 항목 | KISA ISMS-P 참고 영역 | 개인정보 안전성 확보조치 | OWASP ASVS v5.0 | NIST CSF 2.0 |
|---|---|---|---|---|
| 교차 출처 격리 & CSP | 2.10 시스템 및 서비스 보안관리 | 접근통제 · 악성프로그램 방지 | V3.4 Browser Security Mechanism Headers, V3.5 Browser Origin Separation | PR.PS (Platform Security) |
| 1회용 프레임 토큰 & `Origin` 검증 | 2.5 인증 및 권한관리 | 접근권한 관리 · 접속기록 | V9.1 Token source and integrity, V9.2 Token content, V8.3 Operation Level Authorization | PR.AA (Identity & Access) |
| Passkey Step-Up 재인증 | 2.5.3 사용자 인증 | 안전한 인증수단 적용 | V6.5 General MFA, V6.7 Cryptographic authentication mechanism | PR.AA-03 |
| 감사 로그 & 민감정보 마스킹 | 2.9 시스템 운영 · 로그 관리 | 접속기록의 보관 및 점검 | V16.2 General Logging, V16.3 Security Events, V16.4 Log Protection | DE.CM (Continuous Monitoring) |

> *본 매핑은 실무 참고용이며, 실제 인증 심사 시에는 최신 [KISA ISMS-P](https://isms-p.or.kr) 및 [개인정보보호위원회](https://www.pipc.go.kr) 고시 원문을 기준으로 확인하시기 바랍니다.*

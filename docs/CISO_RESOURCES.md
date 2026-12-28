# 국내 · 글로벌 CISO 및 SaaS 보안 담당자 필수 리소스 디렉터리

각 기업의 **CISO(정보보호최고책임자), 보안 엔지니어, SaaS 운영자**가 웹 격리·인증·취약점 대응·컴플라이언스 업무에 바로 참고할 수 있도록 공신력 있는 국내외 보안 기관과 기술 표준 사이트를 정리했습니다.

> **기여 환영**: CISO와 SaaS 보안 실무자에게 도움이 되는 공식 가이드·기관·오픈소스 도구가 있다면 [Issue](https://github.com/hajunho/saas-isolated-frame-security/issues)나 PR로 자유롭게 추가해 주세요!

---

## 1. 🇰🇷 국내 공공 · 법정 보안 기관 및 인증 포털

| 기관 / 포털 | 공식 URL | CISO · SaaS 실무 활용 가이드 |
|---|---|---|
| **한국인터넷진흥원 (KISA)** | https://www.kisa.or.kr | 국내 정보보호 정책, 클라우드·SaaS·AI 보안 가이드라인, 중소기업 보안 지원 사업 안내 |
| **KISA 보호나라 & KrCERT/CC** | https://www.boho.or.kr | **매일 확인 권장**: 긴급 보안공지(브라우저·Nginx·오픈소스 제로데이), 취약점 권고, 악성코드/침해사고 신고(118) |
| **KISA ISMS-P / CSAP 인증 누리집** | https://isms-p.or.kr | 정보보호 및 개인정보보호 관리체계(ISMS-P) 인증기준 해설서, 공공 클라우드 보안인증(CSAP) 기준 및 안내서 |
| **개인정보보호위원회 (PIPC)** | https://www.pipc.go.kr | 개인정보보호법 최신 개정사항, 안전성 확보조치 기준 고시, SaaS·AI 개인정보 처리 안내서 및 처분 사례 |
| **개인정보 포털** | https://www.privacy.go.kr | 개인정보 처리방침 작성 지침, 유출 신고, 기술적·관리적 보호조치 실무 자료 |
| **국가법령정보센터 (법제처)** | https://www.law.go.kr | 개인정보 보호법·정보통신망법·안전성 확보조치 기준·ISMS-P 인증기준(고시 별표 7)의 **현재 시행 중인 원문**과 개정 이력 |
| **국정원 국가사이버안보센터 (NCSC)** | https://www.ncsc.go.kr | 국가·공공 클라우드 보안 가이드, 국가 망보안체계(N²SF), 주요 사이버 위협 경보 및 권고문 |
| **금융보안원 (FSI)** | https://www.fsec.or.kr | 전자금융·오픈API·클라우드·인증(FIDO/Passkey)·AI 보안 가이드라인 (비금융 SaaS의 고신뢰 벤치마크로 유용) |

---

## 2. 🇰🇷 국내 CISO 협의회 · 학회 · 보안 커뮤니티

| 단체 / 커뮤니티 | 공식 URL | 특징 및 활용 포인트 |
|---|---|---|
| **한국정보보호최고책임자협의회 (한국CISO협의회)** | https://www.cisokorea.org | 국내 기업 CISO 법정·실무 교류 협의회, 정기 CISO 포럼·세미나, 정보보호 규제·현안 공동 대응 |
| **한국정보보호학회 (KIISC)** | https://www.kiisc.or.kr | 국내 대표 정보보호 학술단체 — 최신 웹·시스템·암호·AI 보안 연구 동향 및 워크숍 |
| **OWASP 서울 챕터 (OWASP Seoul Chapter)** | https://owasp.org/chapters/seoul | 글로벌 OWASP 표준의 서울 챕터 — 웹·API 취약점 방어 세미나, OWASP 가이드 한국어화 및 커뮤니티 교류 |

---

## 3. 🌐 글로벌 웹 격리 · 인증 · 보안 표준 레퍼런스

| 기관 / 프로젝트 | 공식 URL | 핵심 참고 문서 |
|---|---|---|
| **OWASP Foundation** | https://owasp.org | OWASP Top 10, OWASP API Security Top 10, OWASP ASVS v5.0 (Application Security Verification Standard) |
| **OWASP Cheat Sheet Series** | https://cheatsheetseries.owasp.org | *Clickjacking Defense*, *Content Security Policy*, *HTML5 Security (`postMessage`)*, *Cross-Site Request Forgery Prevention* |
| **MDN Web Security** | https://developer.mozilla.org/en-US/docs/Web/Security | `iframe sandbox`, CSP Level 3 (`frame-ancestors`), COOP/COEP/CORP, Same-Origin Policy 명세와 브라우저 호환표 |
| **W3C WebAppSec Working Group** | https://www.w3.org/groups/wg/webappsec/ | CSP, Fetch Metadata (`Sec-Fetch-Dest`, `Sec-Fetch-Site`), Subresource Integrity(SRI) 공식 웹 표준 |
| **FIDO Alliance** | https://fidoalliance.org | Passkey / WebAuthn(FIDO2) 피싱 저항형 인증 아키텍처 — 격리 폼과 함께 적용하는 최강의 Step-Up 인증 |
| **NIST Cybersecurity** | https://www.nist.gov/cyberframework | NIST CSF 2.0, NIST SP 800-63B (디지털 신원·인증 가이드라인) |
| **CISA Secure by Design** | https://www.cisa.gov/securebydesign | SaaS 제조·운영사가 설계 단계부터 기본 보안(Secure by Default)을 내재화하기 위한 CISO 경영 가이드 |
| **PortSwigger Web Security Academy** | https://portswigger.net/web-security | Cross-Origin / DOM `postMessage` / Clickjacking / CORS 오설정 무료 실습 랩 (개발팀 보안 교육 추천) |

---

## 4. 실무 점검 도구 (HTTP 헤더 · CSP · TLS 검증)

- **MDN HTTP Observatory**: https://developer.mozilla.org/en-US/observatory — 배포된 `app.example.com`과 `sandbox.example-secure.net`의 CSP·HSTS·CORP 점수 즉시 진단
- **SecurityHeaders.com**: https://securityheaders.com — HTTP 보안 응답 헤더 빠른 점검
- **Google CSP Evaluator**: https://csp-evaluator.withgoogle.com — 작성한 `Content-Security-Policy`의 우회 취약점 자동 검사
- **SSL Labs Server Test**: https://www.ssllabs.com/ssltest/ — 격리 도메인 TLS/SSL 인증서 및 암호 스위트 등급 확인

---

## 5. CISO 주간 운영 루틴 추천 (Weekly CISO Cadence)
1. **월요일 오전**: [KISA 보호나라 보안공지](https://www.boho.or.kr) 및 [NCSC](https://www.ncsc.go.kr) 신규 취약점 권고 확인 → 사용 중인 Nginx/Node/JVM/브라우저 엔진 패치 우선순위 결정.
2. **분기별 1회**: 민감 입력 폼 목록 재점검 → 신규 관리자/결제/API 키 화면이 격리 프레임과 CSP `frame-ancestors` 정책 안에 포함되었는지 [CISO_CHECKLIST.md](CISO_CHECKLIST.md)로 감사.
3. **배포 전 자동화**: CI 파이프라인에서 격리 프레임 응답 헤더(`CSP`, `Cache-Control: no-store`, `X-Robots-Tag`) 및 프레임 토큰 재사용 차단 테스트 자동 검증.

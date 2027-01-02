# Contributing to SaaS Isolated Frame Security Kit

관심을 가져주셔서 감사합니다! 이 프로젝트는 **모든 SaaS 운영자 · 개발자 · 보안 담당자 · CISO가 실제 현업에서 바로 쓸 수 있는 범용 방어 기법과 보안 리소스를 함께 모아 가는 오픈소스 커뮤니티 저장소**입니다.

작은 오타 수정부터 새로운 프레임워크 어댑터, CISO 실무 체크리스트, 보안 기관 링크 추가까지 모든 기여를 환영합니다.

---

## 이런 기여를 특히 환영합니다!

1. **프레임워크 / 인프라 어댑터 추가 (`reference/`, `templates/`)**
   - Next.js / Nuxt / Vue / Svelte / Angular용 `<IsolatedSecureFrame />` 래퍼
   - FE 개발·바이브 코딩 과정에서 도출된 추가 보안 처리 패턴의 일반화 PR ([FE 바이브 코딩 보안 정책 가이드](docs/FE_VIBE_CODING_SECURITY_POLICY.md))
   - FastAPI / Django / Spring Boot / Go / Rust용 1회용 스코프 프레임 토큰 + Redis anti-replay 예제
   - Cloudflare Workers / AWS CloudFront Functions / Caddy / Envoy용 보안 헤더 템플릿
2. **위협 모델 & 방어 기법 고도화 (`docs/`)**
   - Passkey(WebAuthn) Step-Up 재인증 연동 패턴
   - Fetch Metadata (`Sec-Fetch-Site`, `Sec-Fetch-Dest`) 기반 서버 방어 규칙
   - 실전 브라우저 호환성(Safari ITP, Chrome Partitioned Storage/CHIPS) 경험 공유
3. **국내 · 글로벌 CISO 리소스 보강 (`docs/CISO_RESOURCES.md`, `docs/CISO_CHECKLIST.md`)**
   - KISA, PIPC, FSI, OWASP, NIST 등 공신력 있는 공식 보안 가이드 및 실무 감사 팁
4. **국내외 사고와 대비책 (`docs/KOREA_INCIDENTS_2025_2026.json`, `docs/WORLD_INCIDENTS_2025_2026.json`, `docs/KOREA_DECISIONS_2025_2026.json`)**
   - 새로 알려진 사고, 나중에 밝혀진 원인, 틀린 내용의 수정. 순서는 [AGENTS.md](AGENTS.md)에 있습니다.
   - 해외 사고의 현지 말 요약과 한국어 번역을 읽고 어색하거나 틀린 곳을 고쳐 주세요. AI가 쓰고 원어민이 아직 읽지 않았습니다.
   - 대비책이 "일부"나 "모름"인 문제를 줄이는 코드와 문서

---

## 기여 시 반드시 지켜 주세요 (Zero Internal Data Policy)

- **절대 특정 기업의 내부 자료, 실제 운영 도메인/IP, 내부 관리자 경로, API 키, 비공개 코드를 포함하지 마세요.**
- 모든 예제는 `app.example.com`, `sandbox.example-secure.net`, `api.example.com` 같은 범용(generic) 예시 도메인과 모의(dummy) 테스트 값만 사용해 주세요.
- 보안 방어 효과를 과장하지 않고, **차단 가능한 범위와 보완 통제가 필요한 한계**를 정직하게 기술해 주세요.

---

## Pull Request 절차

1. 저장소를 Fork한 뒤 작업 브랜치를 만듭니다 (`git checkout -b feat/your-adapter`).
2. 변경 사항에 맞는 단위 테스트를 추가하고 실행합니다:
   ```bash
   node --test reference/backend-node/*.test.js reference/frontend-react/domSanitize.test.js tools/*.test.js
   python -W error -m unittest discover -s reference/backend-python-fastapi
   python -W error -m unittest discover -s reference/ops-python
   node tools/incident_map.js --check
   node tools/check_links.js
   ```
3. 민감정보나 사내 URL이 섞이지 않았는지 다시 한 번 확인한 뒤 Pull Request를 올려 주세요.
4. 코드 작성 없이 아이디어·리소스만 제안하고 싶다면 [GitHub Issues](https://github.com/hajunho/saas-isolated-frame-security/issues/new/choose)를 편하게 이용해 주세요!

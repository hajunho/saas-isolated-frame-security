## 변경 요약
<!-- 어떤 FE 기능/화면을 구현·수정했는지 간략히 적어 주세요. -->

---

## 1. 기준 보안 저장소 FE 보안 기준선 점검 (`hajunho/saas-isolated-frame-security`)
<!-- 해당하지 않는 항목은 사유를 괄호로 적고 체크해 주세요. -->
- [ ] **민감 입력 폼 교차 출처 격리**: 관리자 권한/자산 조정, API 키, 결제·정산, 계정 탈퇴 등 민감 폼은 별도 출처 `sandbox` iframe(`allow-scripts allow-forms allow-same-origin`, `referrerpolicy="no-referrer"`)으로 격리했고 서드파티 스크립트가 없다.
- [ ] **1회용 프레임 토큰 & `postMessage` 검증**: CSPRNG(`crypto.randomUUID()`/`getRandomValues()`) `nonce`, 메모리 전용 토큰 보관(저장소 미사용), `event.origin` + `event.source` 이중 검증(`targetOrigin: '*'` 금지), 비민감 영수증 반환을 확인했다.
- [ ] **DOM XSS · Prototype Pollution · Open Redirect 방어**: `hasOwn`/`safeAssign`, `safeHref`(`javascript:`/`//`/`/\` 차단), JSON-LD `< > & ' U+2028 U+2029` 이스케이프를 적용했고 무검증 `innerHTML`/`dangerouslySetInnerHTML`/`eval`이 없다.
- [ ] **CSP3 · SRI · Fetch Metadata · PII 무유출**: 외부 정적 CDN에 SHA-384/512 `integrity` + `crossorigin="anonymous"`를 적용했고, 번들·로그·에러 메시지에 개인정보(PII)나 내부 시크릿이 포함되지 않았다.

---

## 2. 바이브 코딩(AI 보조 코딩) 사용 및 상류 PR 기여 확인
- [ ] **바이브 코딩 사용 여부**:
  - [ ] AI 코딩 도구를 사용하지 않음
  - [ ] AI 코딩 도구를 사용했으며, 사내 `FE_MASTER_PROMPT.md` 및 [`hajunho/saas-isolated-frame-security`](https://github.com/hajunho/saas-isolated-frame-security) 보안 사안을 **생략·우회 없이 적용**함 (임의 프롬프트 미사용)
- [ ] **추가 보안 처리 상류 PR 여부**:
  - [ ] 기준 보안 저장소에 없는 신규 FE 보안 방어 패턴을 추가하지 않음
  - [ ] 신규 FE 보안 처리를 추가했으며, 사내 기밀·영업비밀·PII를 완전히 제거·일반화(Zero Internal Data Policy)하고 사내 반출 승인 후 [`hajunho/saas-isolated-frame-security`](https://github.com/hajunho/saas-isolated-frame-security)에 PR을 제출함 (또는 제출 예정 PR 링크: `#`)

---

## 3. 최종 커밋·PR 실행자('사람') 보안 책임 확인
- [ ] **본 PR의 모든 변경 사항(AI 생성 코드 포함)을 자연인인 본인이 직접 검토·테스트하였으며, 기준 보안 저장소의 바이브 코딩 보안 사안을 미적용하거나 임의 프롬프트로 우회하여 커밋한 경우 그로 인한 보안 책임이 해당 `commit`·PR을 실행한 본인(자연인)에게 귀속됨을 확인합니다.**

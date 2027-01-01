# FE Vibe Coding Security Governance Templates (중소기업 5분 적용 키트)

중소기업·스타트업의 프론트엔드(FE) 저장소에 **AI 바이브 코딩 보안 기준선, 추가 보안 처리의 상류 PR 기여 원칙, 그리고 커밋 실행자('사람') 책임 고지**를 바로 적용할 수 있는 드롭인(Drop-in) 템플릿 모음입니다.

> 상세한 법적 검토 의견(대한민국 민법·근로기준법·개인정보 보호법·저작권법·부정경쟁방지법)과 사내 개발보안지침·외주 계약 특약 편입용 조항 초안은 **[docs/FE_VIBE_CODING_SECURITY_POLICY.md](../../docs/FE_VIBE_CODING_SECURITY_POLICY.md)** 를 참고하세요.

---

## 포함 파일

| 파일 | 용도 |
|---|---|
| [`FE_MASTER_PROMPT.md`](FE_MASTER_PROMPT.md) | AI 코딩 도구(Cursor · Antigravity · Claude Code · Copilot 등)의 Rules / 시스템 프롬프트로 바로 붙여 넣는 법적 조항 형식 FE 개발 마스터 프롬프트 |
| [`PULL_REQUEST_TEMPLATE.md`](PULL_REQUEST_TEMPLATE.md) | FE 저장소의 `.github/pull_request_template.md`로 복사해 매 PR마다 기준 보안 준수·임의 프롬프트 미사용·커밋 실행자('사람') 책임을 증적으로 남기는 체크리스트 |

---

## 5분 적용 방법 (대상 FE 저장소 기준)

### 1) AI 코딩 도구 Rules에 마스터 프롬프트 연결
사용 중인 AI 코딩 도구에 맞춰 `FE_MASTER_PROMPT.md`를 프로젝트 루트 규칙 파일로 복사합니다.

```bash
# 범용 에이전트 (AGENTS.md)
cp templates/vibe-coding/FE_MASTER_PROMPT.md <your-fe-repo>/AGENTS.md

# GitHub Copilot
mkdir -p <your-fe-repo>/.github
cp templates/vibe-coding/FE_MASTER_PROMPT.md <your-fe-repo>/.github/copilot-instructions.md

# Cursor (프로젝트 규칙)
mkdir -p <your-fe-repo>/.cursor/rules
cp templates/vibe-coding/FE_MASTER_PROMPT.md <your-fe-repo>/.cursor/rules/fe-security-baseline.mdc
```

### 2) GitHub PR 템플릿 적용 (커밋 실행자 증적화)
```bash
mkdir -p <your-fe-repo>/.github
cp templates/vibe-coding/PULL_REQUEST_TEMPLATE.md <your-fe-repo>/.github/pull_request_template.md
```

### 3) Git 저장소 최소 거버넌스 설정 (권장)
1. **기본 브랜치 보호 (Branch Protection)**: `main` 직접 `push` 금지 + PR 필수 + 최소 1인 리뷰 승인.
2. **서명 커밋 (`git commit -S`)**: GPG 또는 SSH 서명 커밋을 활성화해 누가(자연인) 최종 커밋했는지 위·변조 불가능한 증적을 남깁니다.
3. **CI 보안 회귀 게이트**: 저장소의 [`domSanitize.test.js`](../../reference/frontend-react/domSanitize.test.js), SRI 검증(`audit_html_external_sri`), 시크릿·PII 스캐너를 CI 필수 통과 항목으로 연결합니다.

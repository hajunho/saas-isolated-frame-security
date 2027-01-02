# 2026 Bilingual SaaS CISO & Security Engineering Playbook (KR / EN)

> **한국어 · English 경영진/CISO 요약 및 30일 실무 도입 플레이북**
>
> *A vendor-neutral, actionable guide uniting 7-Layer Defense-in-Depth, Cross-Origin Isolated Sandbox Framing, Automated 7-Layer Red-Team CI, and 15-Minute IR + Korean PIPC 72-Hour Breach Notification workflows.*

---

## 1. Executive Summary (경영진 · CISO 1페이지 요약)

### 왜 2025–2026년 SaaS 보안은 "단일 WAF"만으로 부족한가?
- **AI 자동화 정찰·스캐너의 상시화**: 프록시 로테이션, 위조된 `Sec-CH-UA` 헤더, `/.mcp.json` 등 LLM/MCP 엔드포인트 탐색이 분 단위로 발생합니다.
- **프록시–앱 파서 불일치(Parser Differentials)**: `X-Original-URL`, `X-Forwarded-Prefix`, RFC 7239 `Forwarded`, 중복 슬래시(`//admin`), CL.TE 요청 밀수가 단일 경계를 우회합니다.
- **클라우드 SSRF & 웹훅 재전송**: IPv6 NAT64(`64:ff9b::/96`), 6to4, Teredo, AWS IPv6 IMDS(`fd00:ec2::254`) 및 리다이렉트 피벗으로 내부 자격 증명을 탈취합니다.
- **서드파티 공급망 & DOM XSS**: 외부 CDN 스크립트 변조(SRI 미고정), JSON-LD `</script>` 탈출, Prototype Pollution, 메인 앱 DOM에 혼재된 민감 폼(결제·API 키·권한 변경)이 직접적인 계정 장악으로 이어집니다.

### Why Single-Perimeter WAFs Fail Modern SaaS (2025–2026)
Modern SaaS exploitation targets **boundary seams**: proxy-to-app header normalization mismatches, stateless JWT revocation gaps, IPv6-transition SSRF bypasses, unpinned CDN scripts, and compromised third-party scripts reading sensitive forms in the main DOM. **Defense-in-Depth across 7 independent layers** guarantees that defeating one control still fails closed at the next layer—and every control is verified continuously in CI.

---

## 2. 30-Day Phased Rollout Roadmap (30일 단계별 도입 로드맵)

### Week 1 — P0: Edge, Host/Smuggling Hygiene & Host Isolation (L1–L3)
| Priority | Action (KR / EN) | Reference Artifact |
|---|---|---|
| **P0** | CDN/LB 공식 대역만 `trusted_proxies` 허용, `X-Original-URL`/`X-Rewrite-URL`/`X-Forwarded-Prefix`/`Forwarded` 엣지 스트리핑 + 앱 게이트웨이 `400`/`421` 이중 차단 | `templates/caddy/Caddyfile.hardened`<br>`templates/nginx/reverse-proxy-hardened.conf`<br>`reference/backend-node/securityGateway.js`<br>`reference/backend-python-fastapi/security_gateway.py` |
| **P0** | 중복 `Host`, `CL.TE`/`TE.CL`, `TRACE`/`TRACK`(`405`), 헤더 폭탄(`431`), 다중 퍼센트 디코딩 경로 탐색(`400`) 차단 | `security_gateway.py` / `securityGateway.js` |
| **P0** | 도커 호스트 미끼 포트(`3000`/`8000`) UFW + Fail2Ban `nftables` `input`+`forward` 이중 체인 차단 | `templates/host-firewall/README.md` |

### Week 2 — P0: Auth, Zero-Pickle, SSRF & Webhook Integrity (L5–L6)
| Priority | Action (KR / EN) | Reference Artifact |
|---|---|---|
| **P0** | Strict 3-Segment JWS 사전 검증(`alg`/`typ`/평면 헤더 화이트리스트) + 멀티워커 HMAC-SHA256 `jti` 취소 목록 + `__Host-` 쿠키 + 안전한 내부 리다이렉트(`CWE-601`) | `security_gateway.py` / `securityGateway.js` |
| **P0** | `pickle` 완전 제거(`CWE-502` 종결) 및 HMAC-SHA256 서명 JSON 원자 교체 저장소 전환 | `SignedJsonStore` (`security_gateway.py`) |
| **P0** | 아웃바운드 SSRF 5중 차단(IPv4/IPv6 NAT64/6to4/Teredo/IMDS `fd00:ec2::254`/Zone ID/DNS Pinning/리다이렉트 금지) + Standard Webhooks v1(`webhook-id`/`timestamp`/`v1,` 서명 + Nonce 재전송 차단) | `security_gateway.py`<br>`reference/backend-node/standardWebhook.js` |

### Week 3 — P1: Browser Origin Isolation, CSP3, SRI & Privacy/Compliance (L4 & L7)
| Priority | Action (KR / EN) | Reference Artifact |
|---|---|---|
| **P1** | 민감 폼 별도 eTLD+1 교차 출처 격리 프레임 + 1회용 `jti` 프레임 토큰 + `Sec-Fetch-Site/Mode/Dest` Fetch Metadata 정책 | `reference/backend-node/frameToken.js`<br>`reference/backend-node/fetchMetadata.js`<br>`reference/backend-python-fastapi/fetch_metadata.py`<br>`reference/frontend-react/IsolatedSecureFrame.jsx` |
| **P1** | CSP3(`worker-src`, `manifest-src`, `media-src`, `script-src-attr 'none'`, `/admin` `frame-ancestors 'none'` + `DENY`), W3C `Reporting-Endpoints`, CDN SHA-512 SRI 핀 고정, DOM/JSON-LD 이스케이프 | `reference/frontend-react/domSanitize.js`<br>`security_gateway.py` (`serialize_script_json`, `parse_and_scrub_csp_reports`) |
| **P1** | 개인정보보호법(PIPC)·KISA ISMS-P·ISO 27001:2022·NIST CSF 2.0·OWASP ASVS v5.0 매핑, PII/OPSEC 0건 자동 감사, RFC 9116 `/.well-known/security.txt` (<1년 갱신) | `docs/COMPLIANCE_CROSSWALK_2026.md`<br>`docs/SAAS_SECURITY_CONTROLS_OPEN_TAXONOMY.json` |

### Week 4 — P2: CIS Docker v1.8.0 Hardening & Automated 7-Layer Red-Team CI (L2 & L7)
| Priority | Action (KR / EN) | Reference Artifact |
|---|---|---|
| **P2** | `read_only: true`, `tmpfs` `noexec,nosuid,nodev`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit`, 배포 후 `audit_container_cis_inspect()` 자동 게이트 | `templates/container-hardening/README.md` |
| **P2** | 배포 후 무파괴 7계층 레드팀 자가 점검(OWASP WSTG 기반 17개 점검) CI/CD 상시 편입 | `reference/backend-python-fastapi/redteam_audit.py` |

---

## 3. Cross-Language Parity Matrix (언어·인프라별 레퍼런스 매핑)

| Security Capability | Python (FastAPI/ASGI) | Node.js (HTTP/Express) | Frontend / Other | Edge / Host Template |
|---|---|---|---|---|
| **L1 Edge Proxy & Header Strip** | `security_gateway.py` | `securityGateway.js` | — | `templates/caddy/Caddyfile.hardened`<br>`templates/nginx/reverse-proxy-hardened.conf` |
| **L2 Container & Host Trap** | `audit_container_cis_inspect` | — | — | `templates/container-hardening/`<br>`templates/host-firewall/` |
| **L3 Gateway (Host/Smuggle/HPP/Scan/CH-UA)** | `SecurityGatewayEvaluator` | `createSecurityGateway` | — | Caddy/Nginx method & dotfile deny |
| **L4 Headers, CSP3, Fetch Metadata, Sandbox** | `build_security_headers`, `fetch_metadata.py` | `buildSecurityHeaders`, `fetchMetadata.js`, `frameToken.js` | `IsolatedSecureFrame.jsx`, `domSanitize.js`, `FrameTokenService.kt` | `templates/nginx/isolated-sandbox-frame.conf`<br>`templates/caddy/Caddyfile.hardened` |
| **L5 Auth, JWS, jti Revoke, `__Host-`, Redirect** | `validate_strict_jws_structure`, `SignedJtiRevocationStore`, `build_host_cookie_header`, `safe_internal_redirect` | `buildHostCookieHeader`, `readHostCookie`, `safeInternalRedirect` | `SandboxFormBridge.js` | — |
| **L6 Zero-Pickle, XXE, IPv6 SSRF, Webhooks, JSON Depth** | `SignedJsonStore`, `safe_xml_fromstring`, `is_strictly_global_ip`, `StandardWebhookVerifier`, `JsonDepthTracker` | `isStrictlyGlobalIp`, `createStandardWebhookVerifier`, `JsonDepthTracker` | — | — |
| **L7 Red-Team CI, SRI, RFC 9116, PII/OPSEC, GRC JSONL** | `redteam_audit.py`, `audit_html_external_sri`, `audit_security_txt_rfc9116`, `audit_text_pii_and_opsec`, `export_controls_jsonl` | `domSanitize.test.js`, `securityGateway.test.js` | `.github/workflows/ci.yml` | — |

---

## 4. 15-Minute Incident Response (IR) & 72-Hour PIPC/KISA Checklist

> 빈칸을 채워 바로 쓰는 [첫 1시간 순서표, 신고·통지 초안](../templates/sme-ops/INCIDENT_NOTICE.md)이 따로 있습니다. 사고가 나기 전에 1장을 채워 종이로 뽑아 두세요. / A fill-in first-hour sheet and notice drafts (Korean) are in the same file.

### First 15 Minutes (초동 15분 대응)
1. **T+0–3m (Contain / 격리)**:
   - 의심 IP/서브넷을 엣지 WAF 또는 `nftables` `input`/`forward` 체인에서 즉시 차단.
   - 세션 탈취가 의심되면 서명 키 순환 또는 `SignedJtiRevocationStore`로 피해 `jti` 즉시 폐기. 폐기 목록의 서명 키까지 바꿨다면 옛 목록 파일도 지웁니다. 남겨 두면 서명이 맞지 않아 모든 요청이 거절됩니다.
   - 컨테이너 침해 의심 시 컨테이너를 즉시 삭제하지 말고 `docker inspect`, `docker logs`, `/proc` 상태 스냅샷으로 휘발성 증거를 먼저 보존.
2. **T+3–8m (Scope / 영향 범위 식별)**:
   - `/.env`, 관리자 경로(`/admin`, `/api/admin`), 인증 실패 급증, 비정상 대량 다운로드(PIPC 제8조 접속기록) 로그 대조.
   - 공유 엣지 프록시 환경이라면 인접 서비스의 정상 응답(`200 OK`) 및 교차 테넌트 격리 무결성 동시 점검.
3. **T+8–15m (Verify & Recover / 복구 및 회귀 검증)**:
   - 취약 패치 적용 후 무중단(Blue-Green) 롤아웃 수행.
   - `redteam_audit.py` + `audit_container_cis_inspect` + `audit_text_pii_and_opsec` 전수 통과 확인.

### Statutory Breach Notification (한국 법정 통지·신고 기준 — 2026년 12월 시행 법령)

| 알게 된 상황 | 누구에게 | 기한 | 근거 |
|---|---|---|---|
| 개인정보의 분실·도난·유출·위조·변조·훼손 (**인원수와 무관**) | 해당 정보주체 | **72시간 이내** 통지 | [개인정보 보호법 제34조 제1항](https://www.law.go.kr/%EB%B2%95%EB%A0%B9/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EB%B3%B4%ED%98%B8%EB%B2%95/%EC%A0%9C34%EC%A1%B0), [시행령 제39조](https://www.law.go.kr/%EB%B2%95%EB%A0%B9/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EB%B3%B4%ED%98%B8%EB%B2%95%EC%8B%9C%ED%96%89%EB%A0%B9/%EC%A0%9C39%EC%A1%B0) |
| **유출 가능성** (2026-09-11 신설): 불법 접근으로 유출이 의심되지만 누구의 정보인지 특정하기 어렵거나, 일부 유출이 확인돼 다른 사람의 정보도 유출됐을 수 있는 경우 | 가능성이 있는 **모든** 정보주체 | **72시간 이내** 통지 | 같은 법 제34조 제2항, [시행령 제39조의2](https://www.law.go.kr/%EB%B2%95%EB%A0%B9/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EB%B3%B4%ED%98%B8%EB%B2%95%EC%8B%9C%ED%96%89%EB%A0%B9/%EC%A0%9C39%EC%A1%B0%EC%9D%982)·제39조의3 |
| 유출이 ① 1,000명 이상, ② 민감정보·고유식별정보, ③ 외부의 불법 접근 중 **하나라도** 해당 | 개인정보보호위원회 또는 KISA | **72시간 이내** 신고 | 같은 법 제34조 제4항, [시행령 제40조](https://www.law.go.kr/%EB%B2%95%EB%A0%B9/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EB%B3%B4%ED%98%B8%EB%B2%95%EC%8B%9C%ED%96%89%EB%A0%B9/%EC%A0%9C40%EC%A1%B0) |
| 침해사고 발생 (**개인정보 유출이 없어도**) | 과학기술정보통신부 또는 KISA(보호나라) | **24시간 이내** 신고 | [정보통신망법 제48조의3 제1항](https://www.law.go.kr/%EB%B2%95%EB%A0%B9/%EC%A0%95%EB%B3%B4%ED%86%B5%EC%8B%A0%EB%A7%9D%EC%9D%B4%EC%9A%A9%EC%B4%89%EC%A7%84%EB%B0%8F%EC%A0%95%EB%B3%B4%EB%B3%B4%ED%98%B8%EB%93%B1%EC%97%90%EA%B4%80%ED%95%9C%EB%B2%95%EB%A5%A0/%EC%A0%9C48%EC%A1%B0%EC%9D%983) |
| 침해사고로 ① 장애·중단이 2시간 이상 지속, ② 이용자 정보가 유출·훼손됐거나 그 가능성, ③ 그에 준하는 중대한 영향 (2026-10-01 신설) | 해당 서비스 이용자 | **지체 없이** 통지 | 같은 법 제48조의3 제4항, [시행령 제58조의9](https://www.law.go.kr/%EB%B2%95%EB%A0%B9/%EC%A0%95%EB%B3%B4%ED%86%B5%EC%8B%A0%EB%A7%9D%EC%9D%B4%EC%9A%A9%EC%B4%89%EC%A7%84%EB%B0%8F%EC%A0%95%EB%B3%B4%EB%B3%B4%ED%98%B8%EB%93%B1%EC%97%90%EA%B4%80%ED%95%9C%EB%B2%95%EB%A5%A0%EC%8B%9C%ED%96%89%EB%A0%B9/%EC%A0%9C58%EC%A1%B0%EC%9D%989) |

- **조사가 끝날 때까지 기다리지 마세요.** 기한은 사실을 알게 된 때부터 셉니다. 원인이나 규모를 다 파악하지 못했다면 확인된 내용부터 알리고, 나머지는 확인되는 즉시 추가합니다(침해사고 신고는 확인 후 24시간 이내).
- **유출 통지에 넣을 내용은 여섯 가지입니다.** 유출된 항목, 시점과 경위, 피해를 줄이는 방법, 회사의 대응과 피해 구제 절차, 담당 부서와 연락처, 그리고 2026-09-11부터 **손해배상·분쟁조정 등 정보주체의 권리와 행사 방법**입니다(법 제34조 제1항). 항목이나 시점을 아직 모르면 그때까지 확인된 내용과 나머지 네 가지를 먼저 알립니다(시행령 제39조 제2항).
- **유출 가능성 통지는 결론까지 알려야 끝납니다.** 72시간 안에 실제 유출이 확인되면 가능성 통지 대신 유출 통지를 합니다. 가능성을 통지한 뒤 유출로 확인되면 유출 통지를 다시 하고, 유출이 아닌 것으로 확인되면 그 사실을 즉시 알립니다(시행령 제39조의3).
- **72시간 기한의 예외는 좁습니다.** 천재지변 등 부득이한 사유가 있거나, 유출 통지(표 첫 줄)에서 추가 유출을 막는 긴급 조치가 필요할 때는 사유가 해소된 즉시 알립니다. 유출 경로를 확인하고 정보를 회수·삭제해 피해 가능성이 현저히 낮아졌다면 신고(표 셋째 줄)는 생략할 수 있지만, 정보주체 통지는 생략할 수 없습니다. 연락처를 모르는 등 정당한 사유가 있으면 홈페이지에 30일 이상 게시하는 것으로 갈음할 수 있습니다.
- **증적 보존**: 접속기록은 1년 이상 보관합니다. 5만 명 이상의 개인정보, 고유식별정보·민감정보를 처리하는 시스템이거나 기간통신사업자라면 2년 이상입니다. 권한 부여·변경·말소 내역은 3년 이상 보관합니다. ([안전성 확보조치 기준](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80) 제8조 제1항, 제5조 제3항)
- **과징금·과태료**: 개인정보 유출은 전체 매출액의 3% 이하이고, 고의·중과실로 3년 안에 같은 위반을 반복했거나 피해자가 1,000만 명 이상인 경우, 또는 시정명령을 따르지 않아 유출된 경우에는 10% 이하입니다. 안전조치를 다했다면 유출만으로는 부과되지 않으므로 평소의 점검 증적이 중요합니다(개인정보 보호법 제64조의2). 침해사고 신고를 하지 않거나 늦으면 5천만 원 이하, 이용자에게 통지하지 않으면 3천만 원 이하의 과태료이고(정보통신망법 제76조), 고의·중과실로 5년 안에 2회 이상 발생하면 매출액의 3% 이하 과징금이 가능합니다(제48조의8).

> **English summary.** The clock starts when you learn of the event, not when the investigation ends. **Within 72 hours**: notify every person whose data was leaked, however few (PIPA Art. 34(1)); since 2026-09-11, also everyone whose data *may* have been leaked (Art. 34(2)); and report to PIPC or KISA if 1,000 or more people, sensitive or unique-identifier data, or illegal outside access is involved (Art. 34(4)). **Within 24 hours**: report any intrusion to MSIT or KISA, even without a personal-data leak (Network Act Art. 48-3(1)). **Without delay**, since 2026-10-01: tell users if the service was down for two hours or more, or if their data was or may have been affected (Art. 48-3(4)).
>
> *법률 자문이 아닙니다. 실제 사고에서는 위 링크의 현행 원문과 법무 담당자의 판단을 따르세요. / Not legal advice: check the current text and your counsel.*

---

## 5. Continuous Verification Command (CI 1-Line Check)

```bash
# Node.js parity tests (Frame Token, Fetch Metadata, Standard Webhooks, Security Gateway, DOM Sanitizer)
node --test reference/backend-node/*.test.js reference/frontend-react/domSanitize.test.js

# Python 7-Layer & Automated Red-Team tests (strict warnings-as-errors)
python -W error -m unittest discover -s reference/backend-python-fastapi -v

# SME operations checks (Python) and the incident map (Node.js)
python -W error -m unittest discover -s reference/ops-python -v
node --test tools/*.test.js && node tools/incident_map.js --check && node tools/check_links.js
```

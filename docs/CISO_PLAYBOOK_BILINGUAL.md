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

### Week 4 — P2: CIS Docker v1.7 Hardening & Automated 7-Layer Red-Team CI (L2 & L7)
| Priority | Action (KR / EN) | Reference Artifact |
|---|---|---|
| **P2** | `read_only: true`, `tmpfs` `noexec,nosuid,nodev`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit`, 배포 후 `audit_container_cis_inspect()` 자동 게이트 | `templates/container-hardening/README.md` |
| **P2** | 배포 후 무파괴 7계층 레드팀 자가 점검(OWASP WSTG 기반 30+ 프로브) CI/CD 상시 편입 | `reference/backend-python-fastapi/redteam_audit.py` |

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

### First 15 Minutes (초동 15분 대응)
1. **T+0–3m (Contain / 격리)**:
   - 의심 IP/서브넷을 엣지 WAF 또는 `nftables` `input`/`forward` 체인에서 즉시 차단.
   - 세션 탈취가 의심되면 서명 키 순환 또는 `SignedJtiRevocationStore`로 피해 `jti` 즉시 폐기.
   - 컨테이너 침해 의심 시 컨테이너를 즉시 삭제하지 말고 `docker inspect`, `docker logs`, `/proc` 상태 스냅샷으로 휘발성 증거를 먼저 보존.
2. **T+3–8m (Scope / 영향 범위 식별)**:
   - `/.env`, 관리자 경로(`/admin`, `/api/admin`), 인증 실패 급증, 비정상 대량 다운로드(PIPC 제8조 접속기록) 로그 대조.
   - 공유 엣지 프록시 환경이라면 인접 서비스의 정상 응답(`200 OK`) 및 교차 테넌트 격리 무결성 동시 점검.
3. **T+8–15m (Verify & Recover / 복구 및 회귀 검증)**:
   - 취약 패치 적용 후 무중단(Blue-Green) 롤아웃 수행.
   - `redteam_audit.py` + `audit_container_cis_inspect` + `audit_text_pii_and_opsec` 전수 통과 확인.

### Statutory Breach Notification (한국 법정 신고 기준 — 2026)
- **개인정보보호위원회(PIPC) / KISA 개인정보 침해신고센터**: 개인정보 유출 인지 후 **72시간 이내** 정보주체 통지 및 신고(1,000명 이상 유출, 민감정보·고유식별정보 유출, 또는 외부 불법 접근에 의한 유출 시 의무).
- **KISA 보호나라 (KrCERT/CC)**: 정보통신망 침해사고 발생 인지 후 **24시간 이내** 최초 신고(정보통신망법 제48조의3).
- **증적 보존**: 접속기록(최소 1년, 대규모/민감정보 처리 시 2년 이상) 및 변경 이력을 위변조 불가능한 저장소에 보관.

---

## 5. Continuous Verification Command (CI 1-Line Check)

```bash
# Node.js parity tests (Frame Token, Fetch Metadata, Standard Webhooks, Security Gateway, DOM Sanitizer)
node --test reference/backend-node/*.test.js reference/frontend-react/domSanitize.test.js

# Python 7-Layer & Automated Red-Team tests (strict warnings-as-errors)
python -W error -m unittest discover -s reference/backend-python-fastapi -v
```

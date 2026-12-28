# Fetch Metadata로 격리 프레임 굳히기 (Sec-Fetch-Site · Mode · Dest)

브라우저는 HTTPS(와 `localhost`) 요청마다 **이 요청이 어떻게 시작됐는지**를 세 헤더로 알려 줍니다. 페이지 스크립트는 이 값을 만들거나 바꿀 수 없습니다(forbidden request header). 그래서 서버는 토큰 소비나 DB 조회 같은 작업을 하기 전에, 요청이 다른 사이트의 `<form>` POST인지, `<img>`·`<script>` 탐지인지, 최상위 직접 방문인지, iframe 로드인지, 페이지 자신의 `fetch()`인지 구분할 수 있습니다.

| 헤더 | 뜻 | 예 |
|---|---|---|
| `Sec-Fetch-Site` | 요청을 시작한 쪽과 대상의 관계 | `same-origin`, `same-site`, `cross-site`, `none`(주소창·북마크) |
| `Sec-Fetch-Mode` | 요청 방식 | `navigate`, `cors`, `no-cors`, `same-origin`, `websocket` |
| `Sec-Fetch-Dest` | 결과를 쓸 곳 | `document`, `iframe`, `image`, `script`, `style`, `empty`(fetch) … |

지원 브라우저: Chromium 80+, Firefox 90+, Safari 16.4+ (MDN 호환표 기준). 이 저장소의 이중 출처 데모로 **Chromium·Firefox·WebKit(Playwright 1.65 빌드, 2026-12)** 세 엔진을 직접 돌려, 아래 3장의 값이 모두 같게 오는 것을 확인했습니다.

레퍼런스 구현: [fetchMetadata.js](../reference/backend-node/fetchMetadata.js) (Node, 무의존성) · [fetch_metadata.py](../reference/backend-python-fastapi/fetch_metadata.py) (Python, 표준 라이브러리 + 순수 ASGI 미들웨어)

---

## 1. 격리 프레임 패턴에 왜 더하나요?

| 남는 틈 | 기존 통제 | Fetch Metadata가 더하는 것 |
|---|---|---|
| 민감 폼 페이지를 최상위 창으로 열기(주소창·링크·`window.open`), `<object>`/`<embed>`로 넣기 | CSP `frame-ancestors`는 **누가 iframe으로 넣을 수 있는지**만 정함 | 폼 문서를 `navigate` + `iframe`일 때만 내줌 → 최상위·object·fetch 읽기는 403 |
| 다른 사이트가 토큰 발급 API를 `no-cors` POST로 호출 | `Origin` 검사(빠뜨리기 쉬움) | 토큰 발급·제출 API는 `same-origin` `fetch()`만 통과 |
| 다른 사이트의 `<script src>`·`<img>`로 응답 존재·크기 탐지 (XSSI, XS-Leaks) | 없음(GET 하위 리소스는 Origin도 없음) | `cross-site` + `no-cors` 하위 리소스 요청 거절 |
| 다른 사이트에서 WebSocket 연결 (CSWSH) | `Origin` 검사 | `cross-site` + `websocket` 거절 |

---

## 2. 정책 4가지

| 정책 (Node / Python) | 붙일 곳 | 허용 | 거절 |
|---|---|---|---|
| `resourceIsolationPolicy` / `resource_isolation_policy` | 부모 앱 전체(기본값) | 헤더 없음, `same-origin`, `none`, `same-site`(옵션), 다른 사이트에서 온 **최상위 GET 이동**(링크) | 그 밖의 모든 `cross-site`: form POST, `no-cors` 탐지, `cross-site` fetch, iframe/object/embed, WebSocket |
| `framedDocumentPolicy` / `framed_document_policy` | 격리 폼 문서 (`GET /form`) | `GET`/`HEAD` + `navigate` + `iframe`/`frame` | 최상위 열기, object/embed, fetch, POST |
| `sameOriginApiPolicy` / `same_origin_api_policy` | 격리 출처 자신의 제출 API (`POST /api/submit`), 부모의 토큰 발급 API | `same-origin` + `cors`/`same-origin` 모드 + `empty` | `same-site`(형제 서브도메인), `cross-site`, 폼 이동, `no-cors` |
| `corsApiPolicy` / `cors_api_policy` | 별도 API 출처 (`https://api.example.com`) | `cors` 모드 + `empty` + 허용 `Origin` | 폼 POST, `no-cors` 단순 요청(사전 요청 없이 전송됨), 그 밖의 Origin |

모든 정책은 **헤더가 없는 요청을 기본으로 통과**시킵니다(오래된 브라우저·서버 간 호출). 관리형 브라우저만 쓰는 관리자 콘솔처럼 강제할 수 있는 곳은 `allowMissing: false` / `allow_missing=False`로 막습니다.

---

## 3. 실제 브라우저가 보낸 값 (데모 실측)

`LOG_FETCH_METADATA=1 node reference/backend-node/server.js`로 직접 볼 수 있습니다. 부모는 `http://localhost:4100`, 격리 프레임은 `http://127.0.0.1:4200`이라 서로 다른 사이트입니다. 표 전체를 엔진별로 자동 재현하려면 [fetchMetadata.e2e.js](../reference/backend-node/fetchMetadata.e2e.js)를 실행합니다 (Playwright 필요, CI에는 넣지 않음).

```bash
npm i --no-save playwright && npx playwright install chromium firefox webkit
node reference/backend-node/fetchMetadata.e2e.js chromium firefox webkit   # 엔진마다 판정 9개
```

판정마다 의도한 통제에만 묶여 있는지 음성 대조군으로도 확인했습니다. `FETCH_METADATA_REPORT_ONLY=1`(기록만)로 돌리면 Fetch Metadata 판정 4개만 실패하고, 격리 프레임 CSP를 `frame-ancestors *`로 풀면 렌더링 판정 1개만 실패합니다.

| 흐름 | Site | Mode | Dest | 결과 |
|---|---|---|---|---|
| 부모 페이지를 주소창으로 열기 | `none` | `navigate` | `document` | 허용 |
| 부모 스크립트의 토큰 발급 `fetch()` | `same-origin` | `cors` | `empty` | 허용 |
| 부모가 격리 폼을 iframe으로 로드 | `cross-site` | `navigate` | `iframe` | 허용 |
| 격리 폼의 CSS / JS | `same-origin` | `no-cors` | `style` / `script` | 허용 |
| 격리 폼의 제출 `fetch()` | `same-origin` | `cors` | `empty` | 허용 |
| 격리 폼 주소를 최상위 창으로 열기 | `none` | `navigate` | `document` | **403** |
| 공격 사이트의 토큰 발급 `no-cors` POST | `cross-site` | `no-cors` | `empty` | **403** |
| 공격 사이트의 `<script src=/form.js>` | `cross-site` | `no-cors` | `script` | **403** |
| 공격 사이트의 숨은 iframe을 향한 `<form>` POST | `cross-site` | `navigate` | `iframe` | **403** |
| 공격 사이트의 `<iframe src=/form>` | `cross-site` | `navigate` | `iframe` | 서버는 허용, **CSP `frame-ancestors`가 렌더링 차단** |
| `sandbox`에 `allow-same-origin` **없는** iframe의 자기 출처 `fetch()` | `cross-site` | `cors` | `empty` (`Origin: null`) | **403** (fail-closed) |

> 마지막 두 줄이 이 기법의 경계입니다. Fetch Metadata에는 **부모의 출처가 없으므로** 어떤 부모가 프레임을 넣는지는 여전히 CSP `frame-ancestors`가 정합니다. 그리고 `allow-same-origin`을 뺀 샌드박스 프레임은 출처가 불투명해져 자기 API조차 `cross-site`로 보입니다.

---

## 4. 적용 예

**Node (http / Express)**
```js
const {
  resourceIsolationPolicy, framedDocumentPolicy, sameOriginApiPolicy,
  enforceFetchMetadata, fetchMetadataMiddleware,
} = require('./fetchMetadata');

// Express: 경로별 정책 → 나머지는 기본 정책
app.get('/form', fetchMetadataMiddleware(framedDocumentPolicy()));
app.post('/api/submit', fetchMetadataMiddleware(sameOriginApiPolicy()));
app.use(fetchMetadataMiddleware(resourceIsolationPolicy({ allowSameSite: false }), {
  reportOnly: true, // 먼저 기록만 → 정상 흐름 확인 후 끄기
  onDeny: (d, req) => console.warn('fetch-metadata', req.method, req.url, d.reason),
}));
```

**Python (FastAPI / Starlette / 순수 ASGI)**
```python
from fetch_metadata import (
    FetchMetadataMiddleware, framed_document_policy,
    same_origin_api_policy, resource_isolation_policy,
)

app.add_middleware(
    FetchMetadataMiddleware,
    routes={"/form": framed_document_policy(), "/api/submit": same_origin_api_policy()},
    default=resource_isolation_policy(allow_same_site=False),
    report_only=False,
)
```
경로는 **가장 긴 접두어**가 이기고, `/form`은 `/form/step2`에는 맞지만 `/formula`에는 맞지 않습니다. 연속 슬래시는 하나로 합쳐 비교하므로 `//form`도 `/form`의 정책을 따릅니다.

---

## 5. 도입 순서 (운영 체크)

1. **보고만 하기로 먼저 켜기**: `reportOnly` / `report_only`로 1~2주 거절 사유만 기록합니다. (데모에서는 `FETCH_METADATA_REPORT_ONLY=1`로 켜면 로그가 `would reject`로 바뀝니다.)
2. **외부에서 POST로 돌아오는 정상 경로를 찾아 예외 정책 주기**: 결제대행사(PG) 결과 리턴 URL, OAuth/OIDC `response_mode=form_post` 콜백, SAML ACS는 다른 사이트에서 오는 `<form>` POST라 기본 정책에 막힙니다. 이 경로에만 서명·state 검증을 갖춘 별도 정책을 둡니다.
3. **캐시 확인**: 정책을 거친 응답을 CDN이 캐시한다면 `Vary: Sec-Fetch-Site, Sec-Fetch-Mode, Sec-Fetch-Dest`가 유지되는지 확인합니다(레퍼런스는 허용·거절 응답 모두에 붙임). Vary 없이 캐시된 허용 응답은 정책을 거치지 않고 다른 사이트의 탐지 요청에 그대로 나갑니다.
4. **강제 전환 후 회귀 테스트**: 배포 후 `curl`로 `Sec-Fetch-Site: cross-site` + `Sec-Fetch-Mode: no-cors` 요청이 403인지, 최상위 `Sec-Fetch-Dest: document`로 격리 폼을 열면 403인지 확인합니다.

---

## 6. 정직한 한계

| 이것으로 막히지 않는 것 | 이유 | 보완 통제 |
|---|---|---|
| 서버 간 호출·봇·curl 위조 | 헤더는 브라우저 밖에서 마음대로 만들 수 있음 | 1회용 프레임 토큰, `Origin` 검사, 레이트 리밋 |
| 오래된 브라우저 (예: Safari 16.3 이하) | 헤더를 보내지 않음 → 기본 통과 | 같은 토큰·`Origin` 검사 유지. 정적 하위 리소스(JS·CSS)에는 `Cross-Origin-Resource-Policy: same-origin`(Chrome 73+·Firefox 74+·Safari 12+)으로 브라우저 쪽 차단을 겹침. 관리형 브라우저만 쓰는 곳은 `allowMissing: false` |
| 평문 HTTP 운영 | 신뢰할 수 있는 URL(HTTPS·localhost)에만 헤더가 붙음 | HTTPS 강제(HSTS) |
| 장악된 부모 페이지(같은 출처 XSS) | 그 요청은 정상과 똑같이 `same-origin` | 부모 CSP·SRI, Passkey Step-Up 재인증 |
| 어떤 부모가 프레임을 넣었는지 | Fetch Metadata에 부모 출처가 없음 | CSP `frame-ancestors` |
| 형제 서브도메인 탈취 | `same-site`는 같은 출처가 아님 | 민감 경로는 `allowSameSite: false` / `sameOriginApiPolicy` |

참고: [W3C Fetch Metadata Request Headers](https://www.w3.org/TR/fetch-metadata/) · [web.dev — Protect your resources from web attacks with Fetch Metadata](https://web.dev/articles/fetch-metadata) · [MDN Sec-Fetch-Site](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Sec-Fetch-Site)

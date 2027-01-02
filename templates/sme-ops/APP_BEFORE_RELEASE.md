# AI로 만든 앱을 열기 전 30분 점검 (P14 · P25 · P01 · P06)

AI에게 말로 부탁하면 예약 화면, 회원 화면, 주문 화면이 금방 나옵니다. 화면이 잘 움직여도 손님 정보가 밖에 열려 있을 수 있습니다. 2026년 11월에 발표된 [조사](../../docs/world/WORLDWIDE.md#lovable-2026-open-databases)에서는 한 AI 도구로 만든 앱 가운데 Supabase를 쓰는 34,545개를 봤습니다. 24,664개가 로그인하지 않은 사람에게도 자료를 보냈고, 그중 7,403개에서 이메일 주소가 나왔습니다. 일부러 공개한 자료도 섞여 있으므로 모두 유출은 아닙니다.

- **데이터베이스(DB)** 는 회원과 주문을 표로 모아 둔 곳입니다. **Supabase**와 **Firebase**는 DB, 로그인, 파일 보관을 빌려주는 서비스입니다. AI 도구가 자주 씁니다.
- **키**는 프로그램이 서비스에 접속할 때 내는 긴 글자입니다. 공개해도 되는 키와 절대 안 되는 키가 있습니다.
- **브라우저**는 크롬이나 사파리 같은 인터넷 창입니다.

```text
서버가 있는 홈페이지   손님의 브라우저 → 우리 서버가 확인 → DB
AI가 만든 많은 앱      손님의 브라우저 ─────────────────→ DB (문지기는 DB 안의 규칙뿐)
```

아래쪽 그림에서는 DB 주소와 공개 키가 손님의 브라우저에 들어 있어 누구나 꺼내 볼 수 있습니다. 화면에서 단추를 숨겨도 소용이 없습니다. **DB 안의 규칙만 자료를 지킵니다.** 위 조사에서도 이 규칙이 없거나 느슨한 것이 원인이었습니다.

**이미 열려 있었다면** [8장](#8-이미-열려-있었다면)으로 갑니다. 시간이 없으면 [2장](#2-db의-규칙)과 [4장](#4-계정-두-개로-시험하기)부터 합니다. 처음에는 30분보다 오래 걸릴 수 있습니다.

**병원 예약처럼 건강 정보가 들어 있거나, 주민등록번호나 결제 정보를 다루는 앱은 이 점검만으로 열지 않습니다.** 전문가에게도 맡깁니다. [무료로 받을 수 있는 점검](FREE_HELP.md#2-사고가-없을-때-받아-두는-점검)도 있습니다.

우리 앱만 시험합니다. 진짜 손님 정보를 넣기 전에 점검합니다. 이름, 전화번호, 주문을 지어내 시험 계정 두 개를 만들어 둡니다. 서비스 화면의 이름은 2027년 1월 2일의 공식 설명서를 보고 적었습니다.

## 1. 어떤 정보가 있나

[ ] 앱이 묻는 칸을 모두 적습니다. 칸마다 "없으면 일을 못 하나?"라고 묻고, 아니면 지웁니다. 모으지 않은 정보는 유출되지 않습니다. 병원 예약의 "증상" 칸은 건강 정보이니 꼭 필요한지 먼저 봅니다. 주민등록번호는 법에 근거가 있을 때만 받습니다. 남긴 것은 [언제 지울지](KEEP_AND_DELETE.md) 정합니다.

## 2. DB의 규칙

### Supabase를 쓸 때

**RLS**(Row Level Security)는 표의 어느 줄을 누가 볼 수 있는지 정하는 규칙입니다. 표마다 켜야 합니다.

1. [ ] [Security Advisor](https://supabase.com/dashboard/project/_/advisors/security)를 엽니다. Supabase에 들어 있는 점검표입니다. `ERROR`부터 고치고 `WARN`도 모두 읽습니다([항목 설명](https://supabase.com/docs/guides/observability/advisors)).
2. [ ] [postgres-open-check.sql](postgres-open-check.sql)을 열어 모두 복사합니다. SQL은 DB에 묻고 시키는 말입니다. Supabase의 [SQL Editor](https://supabase.com/dashboard/project/_/sql/new)에 붙여 넣고 **Run**을 누릅니다. 이 파일은 읽기만 합니다. 파일 창고(Storage)를 보는 2번은 파일에 적힌 대로 따로 실행합니다.
3. [ ] 결과를 봅니다. `위험`은 열기 전에 고칩니다. `주의`는 공지처럼 모두가 읽는 표라면 괜찮을 수 있습니다. **회원, 예약, 주문 표에 나온 `주의`는 관리자만 통과한다고 확인하기 전까지 위험으로 봅니다.** 결과에 나오는 뷰는 표를 골라 보여 주는 창이고, 함수는 DB 안에서 움직이는 작은 프로그램입니다. 끝줄의 `점검 범위`에 나온 표의 수가 왼쪽 메뉴 **Table Editor**의 표보다 적으면 만드는 사람에게 묻습니다. 결과에는 손님 정보가 없으니 복사해서 보내도 됩니다.
4. [ ] [Data API 설정](https://supabase.com/dashboard/project/_/integrations/data_api/settings)에서 **Automatically expose new tables**를 끕니다. 켜져 있으면 [새로 만든 표가 저절로 밖에 이어집니다](https://supabase.com/docs/guides/api/securing-your-api). 이미 있는 표는 꺼도 그대로 이어져 있으니 3번의 결과를 고쳐야 합니다.

주인만 자기 주문을 읽게 하는 규칙은 이렇게 생겼습니다. `orders`와 `user_id`는 우리 표의 이름으로 바꿉니다. RLS만 켜고 규칙을 만들지 않으면 아무것도 보이지 않습니다. 고장이 아니라 잠긴 것입니다. **느슨한 규칙이 남아 있으면 이 규칙을 더해도 막히지 않습니다.** 하나만 통과해도 열리기 때문입니다. 느슨한 옛 규칙을 지우고 2번을 다시 실행합니다.

```sql
alter table public.orders enable row level security;
create policy "주인만 읽기" on public.orders for select to authenticated
  using ((select auth.uid()) = user_id);
```

키는 **Settings > API Keys**에서 봅니다([공식 설명](https://supabase.com/docs/guides/getting-started/api-keys)).

- **Publishable key**(`sb_publishable_`로 시작, 옛 이름 `anon`): 브라우저에 있어도 됩니다. RLS가 제대로 되어 있을 때만 안전합니다.
- **Secret key**(`sb_secret_`로 시작, 옛 이름 `service_role`): **브라우저에 절대 두지 않습니다.** RLS를 모두 건너뜁니다.
- `anon`과 `service_role`은 둘 다 `eyJ`로 시작합니다. Supabase는 이 옛 키를 2027년 초에 없애기 시작한다고 합니다. 앱이 아직 쓰면 새 키로 바꿉니다.

### Firebase를 쓸 때

Firebase의 규칙은 **Security Rules**입니다. 처음에 **Test mode**를 고르면 [아무나 읽고 고칠 수 있게](https://firebase.google.com/docs/firestore/quickstart) 열립니다.

1. [ ] Firebase 콘솔(관리 화면)에서 쓰고 있는 **Firestore**, **Realtime Database**, **Storage**를 하나씩 열고 **Rules**를 누릅니다. 셋의 규칙은 따로입니다.
2. [ ] `if true`, `if` 없이 끝나는 `allow read;`나 `allow write;`, `".read": true`, `".write": true`를 찾습니다. 모두에게 열렸다는 뜻입니다. `request.time < ...`나 `now < ...`처럼 날짜만 묻는 조건도 그날까지는 모두에게 열려 있습니다.
3. [ ] `request.auth != null`, `request.auth.uid != null`, `auth !== null`처럼 로그인만 묻는 조건인지 봅니다. 가입한 사람이면 누구나 남의 정보까지 본다는 뜻입니다. 줄의 주인과 견주는 조건이 더 있어야 합니다([고치는 예](https://firebase.google.com/docs/rules/insecure-rules)).
4. [ ] **Rules Playground**에서 로그인하지 않은 사람과 다른 회원으로 [시험합니다](https://firebase.google.com/docs/rules/simulator). 둘 다 거절되어야 합니다.

`apiKey`라고 적힌 Firebase 키는 [공개해도 되는 키](https://firebase.google.com/docs/projects/api-keys)입니다. 서비스 계정의 비밀 키(`private_key`가 든 파일)와 AI 서비스 Gemini의 키는 브라우저에 두면 안 됩니다. Gemini 키도 Firebase 키처럼 `AIza`로 시작할 수 있어 글자만 보고는 모릅니다. Google Cloud 콘솔의 **APIs & Services > Credentials**에서 그 키의 **API restrictions**를 엽니다. **Gemini**나 **Generative Language API**가 들어 있으면 브라우저에서 뺍니다.

### 다른 PostgreSQL을 쓸 때

PostgreSQL은 Supabase도 쓰는 DB 프로그램입니다. 관리하는 사람이 같은 SQL 파일을 실행합니다. 이때는 모든 계정에 열린 것만 나옵니다. 앱의 서버가 주인을 확인하는지는 [4장](#4-계정-두-개로-시험하기)으로 시험합니다. DB가 인터넷에서 바로 열리지 않는지는 [밖에서 보는 도구](../../reference/ops-python/outside_check.py)의 `closed_ports`로 봅니다. MySQL이나 다른 DB에는 이 SQL 파일을 쓸 수 없습니다.

## 3. 누구나 내려받는 파일에 든 키

아래 도구는 Python 3.11 이상이 필요하고 이 저장소 폴더에서 실행합니다([준비하는 법](TOOLS.md#1-처음-한-번만-하는-준비)). 어려우면 만드는 사람에게 부탁하고 결과를 함께 봅니다. `dist`는 완성된 화면 파일이 든 폴더입니다. 이름이 `build`나 `out`일 수도 있습니다.

```bash
python reference/ops-python/secret_scan.py build 내앱/dist
python reference/ops-python/secret_scan.py history 내앱
python reference/ops-python/publish_check.py 내앱/dist/members.json
```

1. [ ] 첫 줄은 화면 파일에서 키를 찾습니다. `Supabase 비밀 키`가 나오면 바로 [8장](#8-이미-열려-있었다면)으로 갑니다. `Google API 키`는 공개해도 되는 Firebase 키일 수 있으니 2장의 설명과 견줍니다. 다른 것이 나오면 키를 새로 받고 옛 키를 없앱니다.
2. [ ] 둘째 줄은 예전에 적었다가 지운 키까지 찾습니다. 코드의 바뀐 기록(Git)이 있을 때만 됩니다.
3. [ ] 셋째 줄은 적어 준 파일에서 전화번호, 주민등록번호, 이메일을 찾습니다. 화면 파일 폴더에 있는 표와 문서(`json`, `csv`, `xlsx`)를 넣습니다. AI가 연습용으로 넣은 명단이 그대로 올라가기도 합니다.
4. [ ] **Python이 없어도 이것은 직접 합니다.** 컴퓨터의 크롬에서 우리 앱을 열고 `F12`를 누른 뒤 `Ctrl+Shift+F`(맥은 `Command+Option+F`)를 누릅니다. 이 [검색 칸](https://developer.chrome.com/docs/devtools/search)에 `sb_secret_`와 `private_key`를 하나씩 넣습니다. 옛 키를 쓰는 앱이면 `service_role` 키의 마지막 10글자도 찾습니다. 키가 나오면 [8장](#8-이미-열려-있었다면)으로 갑니다. 이미 연 화면의 파일만 찾으므로, 주문과 회원 화면도 연 뒤에 다시 찾습니다.

## 4. 계정 두 개로 시험하기

1. [ ] 시험 계정 A와 B로 가입하고 주문을 하나씩 넣습니다. 보통 창에는 A, 시크릿 창(로그인이 이어지지 않는 새 창)에는 B로 로그인합니다.
2. [ ] A의 주문 상세 화면 주소를 복사해 B의 창에 넣습니다. 첨부 파일 주소도 해 봅니다. A의 이름이나 주문이 보이면 열지 않습니다. **보이지 않아도 아직 통과가 아닙니다.** 화면만 가리고 DB는 그대로 보내는 앱이 있습니다. 2장의 결과를 고치고 3번까지 합니다.
3. [ ] 만드는 사람은 [two_account_check.py](../../reference/ops-python/two_account_check.py)로 같은 시험을 되풀이합니다. 화면 주소가 아니라 자료를 주는 주소(API)를 [설정 예시](two-accounts.example.json)에 적습니다.

Supabase라면 `path`에 `/rest/v1/orders?id=eq.1001&apikey=공개키`처럼 적고([키를 주소에 넣는 법](https://supabase.com/docs/guides/api/quickstart)), 로그인은 `Authorization: Bearer ...`로 넣습니다. `[위험]`은 남의 자료가 열렸다는 뜻입니다. `[통과]`는 거절당했거나 빈 목록 `[]`만 왔다는 뜻입니다. 이 도구는 읽기만 시험합니다. 고치기와 지우기는 2장에서 규칙을 읽어 확인합니다.

## 5. 로그인하지 않고 밖에서 보기

1. [ ] 로그아웃한 시크릿 창에서 회원, 주문, 관리자 화면의 주소를 바로 엽니다. 내용이 보이면 열지 않습니다.
2. [ ] [outside_check.py](../../reference/ops-python/outside_check.py)에 같은 주소와 자료를 주는 주소를 넣습니다. 아래를 `app-check.json`으로 [점검 파일을 둔 폴더](README.md#2-복사해서-채웁니다)에 저장하고 주소, 공개 키, 시험 주문의 번호(`1001`)와 글자를 바꿉니다. 글자는 **바로 그 표의 그 줄에 들어 있는 것**이어야 합니다. 표에 없는 글자를 적으면 문이 열려 있어도 통과로 나옵니다.

```json
{
  "allowed_hosts": ["app.example.com", "db.example.com"],
  "pages": [
    {"name": "주문 표", "url": "https://db.example.com/rest/v1/orders?id=eq.1001&apikey=공개키", "expect_status": [200], "must_not_contain": ["시험고객 가나다"]},
    {"name": "첫 화면", "url": "https://app.example.com/", "expect_status": [200]}
  ]
}
```

`python reference/ops-python/outside_check.py "$HOME/sme-ops/app-check.json"`을 실행합니다. `[위험]`이면 열지 않습니다. 두 가지를 조심합니다. **공개 키를 빼먹으면 문이 늘 닫힌 것처럼 보입니다.** 그래서 주문 표에는 `200`만 적었습니다. 비밀 키는 주소에 절대 넣지 않습니다. `401`이 나오면 키를 잘못 적었거나 표가 아예 닫힌 것이니 확인합니다. 또 AI가 만든 앱은 어느 화면 주소에나 똑같은 빈 틀을 보내기도 합니다. 화면 주소의 통과만 믿지 말고 자료를 주는 주소를 꼭 넣습니다.

## 6. 만드는 사람에게 물을 것

직접 만든 서버(Node.js)가 있으면 아래 코드를 쓸 수 있습니다. Supabase나 Firebase의 로그인을 쓰면 그 서비스의 설정에서 같은 일을 합니다.

- 훔친 비밀번호로 로그인을 되풀이하면 막나: [loginGuard.js](../../reference/backend-node/loginGuard.js)
- 비밀번호 찾기로 남이 계정을 가져갈 수 없나: [accountRecovery.js](../../reference/backend-node/accountRecovery.js)
- 관리자 화면은 정한 곳에서만, 휴대전화로 한 번 더 확인해야(2단계 인증) 열리나: [adminGate.js](../../reference/backend-node/adminGate.js)
- AI 기능이 할 수 있는 일과 요금에 한도가 있나: [agentGuard.js](../../reference/backend-node/agentGuard.js)

AI 서비스의 키는 서버에만 둡니다. 그 서비스의 관리 화면에서도 요금 한도를 정합니다. Supabase의 [Spend Cap](https://supabase.com/docs/guides/platform/cost-control)은 일부 요금만 막습니다. Firebase의 [예산 알림](https://firebase.google.com/docs/projects/billing/avoid-surprise-bills)은 알려 주기만 합니다. 멈추게 하려면 같은 설명서의 spend cap을 따로 정합니다. 일부 서비스에만 됩니다.

### AI에게 줄 부탁

> 이 앱을 공개하기 전에 아래를 확인하고 증거를 보여 줘. 아직 아무것도 고치지 마.
> 1. 저장하는 개인정보를 표와 칸 이름으로 모두 적어 줘.
> 2. 표, 뷰, 함수, 파일 창고마다 로그인 안 한 사람과 다른 회원이 읽기, 넣기, 고치기, 지우기를 할 수 있는지 표로 만들고, 근거가 되는 규칙의 원문을 붙여 줘.
> 3. 브라우저로 보내는 파일에 든 키를 종류와 파일 이름으로 적어 줘. 키 값은 보여 주지 마.
> 4. 시험 계정 A의 주문을 B와 로그인 안 한 사람이 읽고 고치고 지우려 할 때 실제로 온 답을 보여 줘.
> 5. 확인하지 못한 것을 따로 적어 줘.

**AI가 "안전합니다"라고 해도 증거가 아닙니다.** 하지 않은 시험을 했다고 말하기도 합니다. 2장부터 5장까지는 직접 합니다. AI에게 비밀 키와 진짜 손님 정보를 주지 않습니다. AI가 고친 뒤에는 처음부터 다시 점검합니다.

## 7. 열기 전날

1. [ ] **백업을 만들고 한 번 되살려 봅니다.** Supabase의 무료 요금제에는 [날마다 하는 백업](https://supabase.com/docs/guides/platform/backups)이 없고, 유료 백업에도 창고의 파일은 들어 있지 않습니다. Firestore의 [예약 백업](https://firebase.google.com/docs/firestore/backups)은 유료 요금제(Blaze)에서 직접 켭니다.
2. [ ] **관리 계정을 지킵니다.** Supabase, Firebase, 도메인(홈페이지 주소), 코드 보관 계정에 2단계 인증을 켭니다.
3. [ ] **알림을 받을 사람을 정합니다.** 이름과 밤에 받을 전화번호를 [당번표](ALERT_DUTY.md)에 적습니다.
4. [ ] **끄는 법을 연습합니다.** Supabase는 [Data API](https://supabase.com/dashboard/project/_/integrations/data_api/overview)의 **Enable Data API**를 끄면 브라우저가 표를 읽는 가장 큰 길이 닫힙니다. 다른 길은 따로 닫습니다. 바뀐 줄을 바로 보내 주는 **Realtime**은 [Realtime 설정](https://supabase.com/docs/guides/realtime/settings)의 **Enable Realtime service**를 끕니다. 공개 창고는 Private으로 바꿉니다. 서버 함수(Edge Functions)는 만드는 사람이 닫습니다. Firebase는 규칙을 모두 `if false`(Realtime Database는 `false`)로 바꾸고 **Publish**를 누릅니다. 둘 다 앱이 멈춥니다. 원래 규칙은 먼저 복사해 둡니다.

## 8. 이미 열려 있었다면

1. **시각을 적고 화면을 찍습니다.** 언제 알았는지, 무엇이 열려 있었는지, 지금의 규칙을 남깁니다. 표나 프로젝트를 지우지 않습니다.
2. **바로 닫습니다.** [7장](#7-열기-전날)의 4번대로 끕니다.
3. **접속 기록을 내려받습니다.** Supabase는 기록을 [무료 요금제에서 하루, Pro에서 7일](https://supabase.com/docs/guides/observability/logs)만 둡니다. 한 번에 1,000줄까지만 내려받으므로 시간을 나눠 여러 번 합니다. Firebase는 어떤 기록이 남는지 만드는 사람에게 묻습니다.
4. **비밀 키가 나왔으면 바꿉니다.** 새 키를 만들어 넣고 옛 키를 없앱니다([Supabase의 순서](https://supabase.com/docs/guides/security/rotate-leaked-api-keys)). 누가 쓰고 있으면 앱이 멈추더라도 옛 키부터 없앱니다. `service_role`을 끄면 `anon`도 함께 꺼지니 앱의 공개 키도 Publishable key로 바꿉니다. 만드는 사람은 옛 키를 만든 비밀값(legacy JWT secret)까지 없앱니다.
5. **KISA(한국인터넷진흥원) 118에 전화합니다.** 해킹 상담은 24시간 받습니다. [사고 첫날 초안](INCIDENT_NOTICE.md)을 펴고 차례로 합니다. 누가 가져갔는지 모르더라도 [가능성이 있을 때의 안내](INCIDENT_NOTICE.md#5-유출됐을-가능성이-있을-때의-안내)를 봅니다. 기한은 안 때부터 셉니다.

## 9. 이 점검표로 찾을 수 없는 것

- **틀린 규칙.** SQL 파일은 규칙의 조건이 "누구인지" 묻는지만 봅니다. 묻기는 하지만 틀리게 묻는 규칙은 지나칩니다. 예를 들어 "직원" 조건이 잘못됐거나, 함수가 늘 "예"라고 답하는 때입니다. 위험이 하나도 없어도 안전하다는 뜻이 아닙니다.
- **앱의 다른 부분.** 서버에서 움직이는 함수(Supabase의 Edge Functions, Firebase의 Cloud Functions), 결제 금액 확인, 파일 올리기, 가져다 쓴 부품의 약점은 보지 않습니다.
- **법에서 정한 일.** 개인정보 처리방침, 동의, 정보를 외국 서버에 둘 때의 안내는 보지 않습니다.
- **예전 일과 다음에 바뀔 것.** 기록이 없으면 누가 가져갔는지 알 수 없습니다. AI가 표나 화면을 더하면 다시 열릴 수 있습니다. 바꿀 때마다 2장부터 5장까지 되풀이합니다.
- **저희가 시험한 범위.** SQL 파일은 PostgreSQL 17에 Supabase와 비슷한 표를 100개 넘게 만들어, 실제로 읽히는 것과 결과를 견줬습니다. 진짜 Supabase와 Firebase에 로그인해 보지는 못했습니다. 화면 이름은 바뀔 수 있습니다.

[작은 회사용 도구와 점검표](README.md)로 돌아가기

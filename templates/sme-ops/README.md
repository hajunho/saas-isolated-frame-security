# 매달 30분 점검

퇴사한 사람의 계정, 바꾸지 않은 접속키, 늘 열려 있는 업체 접속은 사고의 시작이 되고, 한곳에만 있는 백업은 사고를 키웁니다. 목록을 만들어 한 달에 한 번 보면 찾을 수 있는 것들입니다.

파일 하나에 우리 회사의 상태를 적어 두면 [sme_ops_check.py](../../reference/ops-python/sme_ops_check.py)가 빠진 것과 늦은 것을 한국어로 알려 줍니다. 프로그램은 그 파일만 읽습니다. 인터넷에 연결하지 않고, 아무것도 바꾸지 않습니다. Python 3.11 이상이면 되고 다른 설치는 필요 없습니다. Python이 처음이면 [점검 도구를 실행하는 법](TOOLS.md)을 먼저 봅니다.

이 폴더에는 그 밖의 상황에 쓰는 문서도 있습니다.

| 하고 싶은 일 | 볼 파일 |
|---|---|
| 매달 30분 점검 | 이 문서와 [inventory.example.json](inventory.example.json) (지어낸 가게로 채운 예시. 답을 보여 주려고 몇 곳을 일부러 틀리게 적었습니다) |
| Python이 처음이다. 점검 도구 14개를 내려받아 실행하고 결과를 읽는 법 | [TOOLS.md](TOOLS.md) |
| 프로그램이 볼 수 없는 직원 PC, 사칭 연락, 클라우드 서비스 설정 점검 | [STAFF_AND_SAAS.md](STAFF_AND_SAAS.md) |
| 계좌를 바꿔 달라는 메일이나 사장 이름의 송금 지시를 받았을 때 | [PAYMENT_FRAUD.md](PAYMENT_FRAUD.md) |
| 비밀번호를 잊었다는 직원이나 고객이 본인인지 확인하기 | [IDENTITY_CHECK.md](IDENTITY_CHECK.md) |
| 연결해 둔 서비스의 목록 만들기, 그 서비스가 뚫렸을 때 끊기 | [CONNECTED_SERVICES.md](CONNECTED_SERVICES.md) |
| 밤과 주말에 알림을 받고 바로 끊을 사람 정하기 | [ALERT_DUTY.md](ALERT_DUTY.md) |
| 시스템이 며칠 멈춰도 주문을 받고 돈을 치르기 | [OUTAGE_PLAN.md](OUTAGE_PLAN.md) |
| 서버, 노트북, 저장장치, 종이 서류를 없애기 | [RETIRE_AND_DISPOSE.md](RETIRE_AND_DISPOSE.md) |
| 고객과 직원의 정보를 얼마나 보관하고 언제 지울지 정하기 | [KEEP_AND_DELETE.md](KEEP_AND_DELETE.md), 기한이 지난 정보를 지우는 도구 [retention_cleanup.py](../../reference/ops-python/retention_cleanup.py), 설정 예시 [retention.example.json](retention.example.json) |
| 회계·재고 프로그램(ERP) 서버와 저장장치(NAS) 점검 | [ERP_AND_NAS.md](ERP_AND_NAS.md) |
| CCTV, 녹화기, 공유기 점검 | [CCTV_AND_DEVICES.md](CCTV_AND_DEVICES.md) |
| AI로 만든 예약·회원 앱을 손님에게 열기 전에 점검하기 | [APP_BEFORE_RELEASE.md](APP_BEFORE_RELEASE.md), 데이터베이스가 남에게 열려 있는지 찾는 [postgres-open-check.sql](postgres-open-check.sql) (Supabase와 PostgreSQL용) |
| 업체 계약서에 보안 조항 붙이기 | [VENDOR_CLAUSES.md](VENDOR_CLAUSES.md) |
| **지금 사고가 났다**: 첫 1시간 순서, 신고와 통지 초안 | [INCIDENT_NOTICE.md](INCIDENT_NOTICE.md) |
| KISA와 공공기관에서 받을 수 있는 점검과 도움, 전화번호 | [FREE_HELP.md](FREE_HELP.md) |
| 외국에 사는 고객의 정보도 유출됐을 때 (영어·일본어 안내문 초안) | [OVERSEAS_CUSTOMER_NOTICE.md](OVERSEAS_CUSTOMER_NOTICE.md) |
| 인터넷에 무엇이 열려 있는지 밖에서 보기 | [outside_check.py](../../reference/ops-python/outside_check.py), 설정 예시 [outside-check.example.json](outside-check.example.json). 잇달아 실행하지 말고 10분쯤 띄웁니다. 공격을 막는 장치가 이 컴퓨터를 공격으로 보고 잠시 막을 수 있습니다 |
| 남이 우리 주소로 메일을 보낼 수 있는지 보기 | [mail_domain_check.py](../../reference/ops-python/mail_domain_check.py). 막는 설정을 넣는 순서는 [STAFF_AND_SAAS.md](STAFF_AND_SAAS.md#우리-주소로-가짜-메일을-보내지-못하게-하는-설정) |
| 홈페이지 폴더에 DB 사본이나 압축 파일이 남아 있는지 보기 | [web_folder_check.py](../../reference/ops-python/web_folder_check.py) |
| 결제 화면에 모르는 스크립트가 들어왔는지 보기 | [page_script_check.py](../../reference/ops-python/page_script_check.py), 설정 예시 [page-scripts.example.json](page-scripts.example.json) |
| 남의 주문이나 서류가 열리는지, 화면에 안 보이는 전화번호까지 서버가 보내는지 시험하기 | [two_account_check.py](../../reference/ops-python/two_account_check.py), 설정 예시 [two-accounts.example.json](two-accounts.example.json) |

## 정부가 2027년 3월까지 점검하라고 한 네 가지

정부는 2026년 12월 18일 [종합대책](https://www.pipc.go.kr/np/cop/bbs/selectBoardArticle.do?bbsId=BS074&mCode=C020010000&nttId=12740)에서 공공기관과 회사가 아래 네 가지를 2027년 1분기까지 스스로 점검하게 하겠다고 밝혔습니다. 이 저장소로는 이렇게 합니다.

| 점검할 것 | 하는 법 |
|---|---|
| 필요 없는 계정과 접근 권한 | 아래 2장의 `accounts`, `secrets`, `vendors`를 채우고 `sme_ops_check.py`를 실행합니다. 퇴사한 사람과 업체에 남은 것, 오래 쓰지 않은 것을 알려 줍니다 |
| 쓰지 않는 홈페이지, 시험용 서버, API(프로그램끼리 자료를 주고받는 통로) | 2장의 `servers`에 모두 적습니다. 안 쓰는 것은 [버리기 전 점검](RETIRE_AND_DISPOSE.md)을 보고 끕니다. 밖에서 열리는지는 [outside_check.py](../../reference/ops-python/outside_check.py)로 봅니다 |
| 고치지 않은 보안 약점 | `servers`의 `last_patched`로 인터넷에 열려 있는 기기의 밀린 업데이트를, `support_ends`로 지원이 끝난 기기를 찾습니다. 개발 부품은 [lockfile_check.py](../../reference/ops-python/lockfile_check.py), ERP와 NAS는 [이 문서](ERP_AND_NAS.md), 카메라와 공유기는 [이 문서](CCTV_AND_DEVICES.md)를 봅니다. **홈페이지 프로그램 자체의 약점은 이 도구로 다 찾지 못합니다.** [무료 점검](FREE_HELP.md#2-사고가-없을-때-받아-두는-점검)을 신청합니다 |
| 보관 기간이 지났는데 지우지 않은 개인정보 | [보관 기간 표](KEEP_AND_DELETE.md)에서 기간을 정하고, [retention_cleanup.py](../../reference/ops-python/retention_cleanup.py)로 몇 건이 지났는지 센 다음 지웁니다 |

- 점검한 날, 찾은 것, 고친 날을 적어 둡니다. 정부는 미리 투자하고 사고에 빨리 대응한 회사의 과징금을 줄여 주겠다고 했습니다.
- 발표문에는 점검하지 않았을 때의 벌칙이 적혀 있지 않습니다. 이 표대로 했다고 정부 점검을 통과했다는 증명이 되지도 않습니다.

## 1. 예시를 먼저 실행합니다

이 저장소 폴더에서 실행합니다. macOS와 Linux에서는 `python` 대신 `python3`를 씁니다.

```bash
python reference/ops-python/sme_ops_check.py templates/sme-ops/inventory.example.json --today 2027-01-02
```

예시의 날짜가 2027년 1월 2일에 맞춰져 있어서 `--today`를 붙였습니다. 우리 회사 파일을 점검할 때는 붙이지 않습니다. 답은 이렇게 나옵니다.

```text
2027-01-02 기준으로 점검했습니다.
적힌 개수: 백업 2, 직원 4, 계정 7, 비밀번호와 키 3, 외부 업체 3, 서버와 기기 4, 예외 2, 개인정보 2

[막힘] backups/상품 사진 (P23)
  문제: 사본이 모두 원본과 같은 곳에 있습니다.
  할 일: 사본 하나는 다른 건물이나 다른 지역에 두세요.

[막힘] vendors/예시 서버관리 (P05, P11)
  문제: 업체의 원격 접속이 늘 열려 있습니다.
  할 일: 평소에는 닫아 두고, 작업할 때만 시간을 정해 여세요.

[막힘] exceptions/주문 알림 메일의 첨부 검사를 끔 (P33)
  문제: 되돌리기로 한 날이 12일 지났습니다.
  할 일: 오늘 되돌리고, 더 필요하면 결정하는 사람이 이유와 새 날짜를 다시 승인하세요.

[막힘] accounts/3번째(쇼핑몰 관리자 화면) (P10)
  문제: 퇴사한 사람의 계정이 남아 있습니다.
  할 일: 오늘 끄고, 꼭 필요한 계정이면 새 주인을 정한 뒤 비밀번호와 2단계 인증을 바꾸세요.

[막힘] secrets/주문 DB 비밀번호 (P07, P10)
  문제: 이 값을 알던 사람이나 업체가 떠난 뒤에 바꾼 기록이 없습니다.
  할 일: 오늘 새 값으로 바꾸고 예전 값은 못 쓰게 하세요(떠난 날에 바꾼 것은 세지 않습니다).

[모름] servers/창고 카메라 (P24)
  문제: '처음 비밀번호를 바꿨는지' 칸에 답이 없습니다(default_password_changed).
  할 일: 확인해서 채우고, 한 적이 없는 일이면 먼저 하고 적으세요.

[주의] accounts/6번째(택배 접수 화면) (P13)
  문제: 145일 동안 쓰지 않은 계정입니다.
  할 일: 필요한 계정인지 확인하고, 아니면 끄세요.

[주의] secrets/홈페이지 인증서 (P07)
  문제: 20일 뒤에 만료됩니다.
  할 일: 만료되기 전에 새로 발급받아 바꾸세요.

막힘 5개, 모름 1개, 주의 2개
끄거나 바꾸거나 지우기 전에 templates/sme-ops/README.md의 '고치기 전에 확인할 것'을 읽으세요.
막힘이나 모름이 남아 있어 통과가 아닙니다.
```

## 2. 복사해서 채웁니다

**이 저장소 폴더 밖**에 복사합니다. 폴더 안에 두면 다른 파일과 함께 공개 저장소에 올라갈 수 있습니다.

**처음 한 번만 실행합니다.** 다시 실행하면 채워 둔 파일이 예시로 바뀝니다. 명령은 Windows PowerShell, macOS, Linux에서 같습니다.

```bash
mkdir "$HOME/sme-ops"
cp templates/sme-ops/inventory.example.json "$HOME/sme-ops/inventory.json"
```

예시 내용을 모두 우리 것으로 바꿉니다. 처음에는 30분보다 오래 걸립니다. 다음 달부터는 바뀐 것만 고칩니다.

- **모르면 `null`로 둡니다.** 짐작해서 쓰지 않습니다. 무엇을 모르는지 아는 것도 점검의 목적입니다. 글자를 쓰는 칸에 `없음`, `해당 없음`, `확인 중`이라고 써도 답이 없는 것으로 봅니다. 날짜, 숫자, `true`와 `false` 칸에 이런 말을 쓰면 점검을 멈춥니다.
- **비밀번호와 키의 값은 적지 않습니다.** 이름과 보관하는 곳만 적습니다.
- 사람은 이름 대신 직원 번호나 별명으로 적습니다.
- 퇴사한 사람과 계약이 끝난 업체를 바로 지우지 않습니다. 떠난 뒤에 비밀번호를 바꿨는지 날짜로 확인하기 때문입니다. 계정을 끄고, 알던 비밀번호와 키를 모두 바꾸고, 업체라면 개인정보 삭제까지 확인한 뒤에 목록에서 지웁니다. 삭제 확인서는 따로 보관합니다.
- 날짜는 `"2027-01-31"`처럼 씁니다. 그렇다와 아니다는 따옴표 없이 `true`와 `false`로 씁니다.
- 아래 표에 나온 칸은 지우지 않고 모두 둡니다. 표에 없는 칸이 있으면 오타로 보고 점검을 멈춥니다.
- 목록이 정말 비어 있으면 `[]`로 두고 파일 맨 아래 `none_because`에 이유를 적습니다. 이유가 없으면 모름으로 나옵니다.

```json
"vendors": [],
"none_because": {"vendors": "서버와 홈페이지를 모두 직접 관리합니다"}
```

### `backups`: 백업

| 칸 | 쓰는 것 | 이러면 걸립니다 |
|---|---|---|
| `name` | 백업하는 자료 이름 | |
| `primary_location` | 원본이 있는 건물이나 지역 | |
| `every_hours` | 몇 시간마다 백업하는지. 매일이면 24, 매주면 168. 사본마다 다르면 가장 긴 간격 | |
| `last_success` | 마지막으로 **성공한** 날. 사본마다 다르면 가장 오래된 날 | 백업 간격의 2배보다 오래됨. 날짜만으로 알 수 없으면 주의 |
| `copies` | 원본 말고 따로 둔 사본. 사본마다 아래 세 칸을 씁니다 | 2개보다 적음 |
| `location` | 사본이 있는 건물이나 지역. 기기 이름은 쓰지 않습니다. 원본과 같은 곳이면 글자까지 똑같이 씁니다 | 모든 사본이 원본과 같은 곳에 있음 |
| `offline_or_immutable` | 평소에 연결을 끊어 두었거나 정한 기간 동안 지울 수 없게 잠갔으면 `true` | `true`인 사본이 없음 |
| `deletable_with_daily_account` | 평소 쓰는 관리자 계정이나 유지보수 업체가 지울 수 있으면 `true` | 모든 사본이 `true` |
| `last_restore_test` | 마지막으로 실제로 복구해 본 날. 쓰고 있는 자료 위가 아니라 다른 곳에 복구해 봅니다 | 180일이 지남 |
| `restore_took_minutes` | 그때 복구에 걸린 시간(분) | |

### `people`: 직원

| 칸 | 쓰는 것 | 이러면 걸립니다 |
|---|---|---|
| `id` | 직원 번호나 별명. 다른 부분에서 사람을 이 id로 적습니다 | |
| `status` | 근무 중이면 `active`, 퇴사했으면 `left` | |
| `left_on` | 퇴사한 날. 근무 중이면 `null`. 퇴사일이 정해졌으면 미리 적어도 됩니다 | 그날이 지났는데 아직 `active` |

### `accounts`: 켜져 있는 계정

관리자 화면, 클라우드, DB, 메일, 은행 계정을 모두 적습니다. 업체가 쓰는 계정도 적습니다. 끈 계정은 목록에서 지웁니다.

| 칸 | 쓰는 것 | 이러면 걸립니다 |
|---|---|---|
| `system` | 어느 시스템의 계정인지 | |
| `account` | 계정 이름 | |
| `owner` | 주인의 id. 프로그램용 계정, 함께 쓰는 계정, 업체가 쓰는 계정도 책임질 우리 직원을 한 명 정합니다 | `people`에 없거나 퇴사함 |
| `kind` | 한 사람용이면 `person`, 프로그램용이면 `service`, 함께 쓰면 `shared`. 출장, 시험, 외주 작업처럼 잠깐 쓰려고 만들었으면 `temporary` | `shared`는 주의, 관리자 권한까지 있으면 막힘 |
| `admin` | 관리자 권한이 있으면 `true` | |
| `mfa` | 2단계 인증을 켰으면 `true` | 관리자 계정인데 `false`. 관리자가 아니어도 사람이 쓰는 계정이면 주의 |
| `last_used` | 마지막으로 쓴 날. 아직 쓰지 않았으면 만든 날 | 90일이 지나면 주의 |
| `ends_on` | 잠깐 쓰는 계정을 끄기로 한 날. 계속 쓰는 계정이면 `null` | 그날이 지남. `temporary`인데 `null`이면 모름, 90일보다 더 뒤이면 주의 |

### `secrets`: 비밀번호와 키

| 칸 | 쓰는 것 | 이러면 걸립니다 |
|---|---|---|
| `name` | 무엇의 비밀번호나 키인지. **값은 적지 않습니다** | |
| `kind` | 종류. 예) 비밀번호, API 키, 인증서, 서명키 | |
| `owner` | 관리하는 사람의 id | `people`에 없거나 퇴사함 |
| `stored_in` | 보관하는 곳. 표 아래에서 고릅니다 | `code`, `laptop`, `chat_or_mail` |
| `known_by` | 값을 알거나 볼 수 있는 사람의 id와 업체 이름. **떠난 사람과 업체도 값을 바꿀 때까지 지우지 않습니다** | `people`에도 `vendors`에도 없는 이름. 아무도 적지 않으면 모름(`hardware`는 `[]`도 됩니다) |
| `last_rotated` | 마지막으로 바꾼 날. 바꾼 적이 없으면 만든 날 | 알던 사람이나 업체가 떠난 뒤에 바꾸지 않음. 떠난 날에 바꾼 것도 걸립니다 |
| `max_age_days` | 며칠마다 바꾸기로 했는지 | 그 기한이 지남 |
| `expires` | 만료되는 날. 만료가 없으면 `"none"` | 지났으면 막힘, 30일 안이면 주의 |

`stored_in`에는 다음 가운데 하나를 씁니다: `secret_manager`(비밀번호 관리 도구), `env_file_restricted`(관리자만 읽을 수 있는 서버 설정 파일), `hardware`(보안 키 같은 전용 장치), `vendor`(업체가 보관. 그 업체의 이름을 `known_by`에도 적습니다), `code`(프로그램 코드 안), `laptop`(직원 PC), `chat_or_mail`(메신저나 메일).

### `vendors`: 외부 업체

서버 관리, 홈페이지 유지보수, 택배, 문자 발송, 결제처럼 우리 시스템이나 고객 정보에 닿는 업체를 적습니다.

| 칸 | 쓰는 것 | 이러면 걸립니다 |
|---|---|---|
| `name` | 업체 이름 | |
| `access` | 접근 방법. 없으면 `none`, 자료만 받으면 `data`, 키로 연결하면 `api_key`, 원격으로 들어오면 `remote`. 둘 이상이면 이 순서에서 뒤에 있는 것 | 계약이 끝났는데 `none`이 아님 |
| `always_open` | 원격 접속이 늘 열려 있으면 `true` | `true` |
| `mfa` | 2단계 인증으로 들어오면 `true` | `remote`인데 `false` |
| `separate_account` | 업체 전용 계정이나 키를 따로 주었으면 `true` | `remote`나 `api_key`인데 `false` |
| `notify_within_hours` | 업체에서 사고가 나면 몇 시간 안에 알려 주기로 계약했는지. 약속이 없으면 `null` | `null`이면 모름, 24를 넘으면 주의 |
| `contract_ends` | 계약이 끝나는 날. 정해진 끝이 없으면 `"none"` | |
| `deletion_confirmed_on` | 계약이 끝난 뒤에 넘겨준 개인정보를 지웠다고 확인받은 날. 아직이면 `null` | 개인정보를 넘겼고 계약이 끝났는데 `null`이거나 계약이 끝나기 전 날짜 |
| `shares_personal_data` | 개인정보를 넘겨주면 `true` | |

`access`가 `remote`나 `api_key`가 아니면 `always_open`, `mfa`, `separate_account`는 `null`로 둡니다. `api_key`이면 `separate_account`만 답합니다.

업체와 약속한 것이 없으면 [계약 조항 초안](VENDOR_CLAUSES.md)으로 정합니다.

### `servers`: 서버와 기기

켜져 있는 것을 모두 적습니다. 카메라, NAS, 공유기, VPN 장비, 시험용 서버도 적습니다.

| 칸 | 쓰는 것 | 이러면 걸립니다 |
|---|---|---|
| `name` | 서버나 기기 이름 | |
| `public` | 인터넷에서 바로 접속되면 `true` | |
| `in_use` | 지금도 쓰면 `true` | `false`는 주의, 인터넷에 열려 있으면 막힘 |
| `owner` | 담당자의 id | `people`에 없거나 퇴사함 |
| `last_patched` | 마지막으로 업데이트한 날. 새로 나온 업데이트가 없었으면 그것을 확인한 날 | 인터넷에 열려 있는데 30일이 지남 |
| `support_ends` | 제조사 지원이 끝나는 날. 찾아봐도 발표된 날이 없으면 `"none"` | 그날이 지남 |
| `open_admin_ports` | 열려 있는 관리용 포트(관리자가 기기에 들어가는 입구의 번호). 예) 원격접속은 `[22, 3389]`. 업체에 묻습니다. 없으면 `[]`, 모르면 `null` | 인터넷에 열려 있는데 하나라도 있음 |
| `default_password_changed` | 처음 비밀번호를 바꿨으면 `true`. 기본 비밀번호가 아예 없는 제품도 `true` | `false` |
| `test_with_real_data` | 시험용이나 개발용인데 진짜 고객 정보를 넣었으면 `true` | `true` |

### `exceptions`: 잠깐 끄거나 미뤄 둔 것

"며칠만"이라며 끈 2단계 인증, 미룬 업데이트, 알면서 아직 고치지 못한 약점을 적습니다. 해외 사고에는 이런 예외가 몇 달, 몇 년 그대로 남아 입구가 된 일이 여러 번 있습니다.

| 칸 | 쓰는 것 | 이러면 걸립니다 |
|---|---|---|
| `name` | 무엇을 끄거나 미뤘는지 | |
| `reason` | 그렇게 한 이유 | |
| `owner` | 되돌릴 사람의 id | `people`에 없거나 퇴사함 |
| `since` | 끄거나 미룬 날. 날짜를 미뤄도 이 날은 고치지 않습니다 | |
| `ends_on` | 되돌리기로 한 날. 날짜 없는 예외는 적을 수 없습니다 | 그날이 지남. `since`부터 90일을 넘으면 주의 |
| `stopgap` | 그동안 대신 막는 방법. 예) 회사 안에서만 접속되게 함 | |

예외가 하나도 없으면 `[]`로 두고, `none_because`에 언제 확인했는지 적습니다. 예) `"exceptions": "1월 2일에 모두 되돌린 것을 확인"`.

### `personal_data`: 개인정보

| 칸 | 쓰는 것 | 이러면 걸립니다 |
|---|---|---|
| `name` | 개인정보 묶음의 이름. 예) 주문과 배송 정보 | |
| `purpose` | 모으는 이유 | |
| `has_resident_number` | 주민등록번호가 있으면 `true` | |
| `legal_basis_for_resident_number` | 주민등록번호를 모으는 법 조항. 예) 소득세법 제164조. 주민등록번호가 없으면 `null` | 주민등록번호가 있는데 조항이 없음 |
| `encrypted` | 암호화해서 저장하면 `true` | 주민등록번호가 있는데 `false` |
| `retention_days` | 며칠 보관하기로 했는지. 윤년까지 세어 3년이면 1096, 5년이면 1827 | |
| `oldest_record` | 가장 오래된 기록의 날짜 | 보관 기간보다 오래됨 |
| `last_purge` | 기간이 지난 기록을 마지막으로 지운 날. 아직 지울 것이 없었으면 `"none"` | |

회원 정보를 탈퇴할 때까지 보관한다면 `retention_days`에는 탈퇴한 뒤 며칠 안에 지우는지를 씁니다. `oldest_record`에는 아직 지우지 않은 탈퇴 회원 가운데 가장 이른 탈퇴 날짜를 씁니다. 남은 탈퇴 회원이 없으면 점검하는 날짜를 씁니다.

### `logs`: 기록과 알림

| 칸 | 쓰는 것 | 이러면 걸립니다 |
|---|---|---|
| `retention_days` | 접속기록을 며칠 보관하는지. 보관하지 않으면 0 | 365보다 작음. 2년 보관 대상이면 730보다 작음 |
| `needs_two_years` | 5만 명 이상의 개인정보, 주민등록번호 같은 고유식별정보, 건강 정보 같은 민감정보 가운데 하나라도 다루면 `true`. 기간통신사업자도 `true` | |
| `copy_outside_server` | 기록을 그 서버 밖에도 보내면 `true` | `false` |
| `last_review` | 마지막으로 기록을 살펴본 날 | 31일이 지남 |
| `alert_tested_on` | 알림이 오는지 마지막으로 시험한 날 | 180일이 지나면 주의 |
| `night_and_weekend_alerts_to` | 밤과 주말에 알림을 받는 사람의 id나 업체 이름 | 비어 있거나, `people`에도 `vendors`에도 없거나, 떠남 |

### `incident_plan`: 사고 대응 계획

사람은 `people`의 id로, 업체는 `vendors`의 이름으로 적습니다. 혼자 일하면 대신할 가족도 `people`에 넣습니다.

| 칸 | 쓰는 것 | 이러면 걸립니다 |
|---|---|---|
| `decision_maker` | 사고 때 결정하는 사람 | 목록에 없거나 떠남 |
| `deputy` | 결정하는 사람이 없을 때 대신할 다른 사람 | 목록에 없거나 떠남. `decision_maker`와 같음 |
| `contacts` | 사고 때 연락할 곳. 신고 기관, 서버 업체, 전문가 | 하나도 없음 |
| `last_drill` | 마지막으로 연습한 날. 실제로 끄거나 신고하지 않고 누가 무엇을 할지 말로 해 봅니다 | 365일이 지남 |
| `notice_template_ready` | 고객 통지문과 신고서 초안이 있으면 `true` | `false` |
| `network_cut_decider` | 인터넷을 끊을지 정하는 사람 | 목록에 없거나 떠남 |
| `outage_plan_ready` | 시스템이 며칠 멈춰도 주문, 결제, 연락을 이어 갈 방법을 적어 종이로 두었으면 `true` | `false` |

통지문과 신고서가 아직 없으면 [초안](INCIDENT_NOTICE.md)을, 멈췄을 때의 방법이 없으면 [중단 대비 계획](OUTAGE_PLAN.md)을 미리 채워 둡니다.

### `money`: 돈 보내기

| 칸 | 쓰는 것 | 이러면 걸립니다 |
|---|---|---|
| `can_pay_or_transfer` | 시스템에서 돈, 포인트, 코인을 보낼 수 있으면 `true`. `false`이면 `two_person_approval`, `daily_limit`, `allowed_accounts_only`는 `null`로 둡니다 | |
| `two_person_approval` | 두 사람이 승인해야 나가면 `true` | `false` |
| `daily_limit` | 하루 한도. 숫자로 적거나, 한도가 있다는 뜻으로 `true` | `false` |
| `allowed_accounts_only` | 미리 등록한 곳으로만 나가면 `true` | `false` |
| `changed_account_confirmed_by_phone` | 거래처가 계좌를 바꾸자고 하면 **전부터 알던 번호로 전화해** 확인하면 `true`. 메일에 적힌 번호로 확인하면 `false`. 모든 회사가 답합니다 | `false` |

확인하는 순서와, 이미 보냈을 때 할 일은 [송금 사기 막기](PAYMENT_FRAUD.md)에 있습니다.

## 3. 매달 이렇게 합니다

달력에 매달 같은 날로 30분을 잡아 둡니다.

1. 지난달에 퇴사한 사람, 끝난 계약, 되돌린 예외를 먼저 고칩니다.
2. 새로 생긴 계정, 키, 서버, 기기를 더합니다.
3. 날짜를 고칩니다. 기억이 아니라 관리 화면에서 보고 적습니다.
4. 실행합니다.
   ```bash
   python reference/ops-python/sme_ops_check.py "$HOME/sme-ops/inventory.json"
   ```
5. 막힘마다 누가 언제까지 고칠지 정합니다.

### 고치기 전에 확인할 것

서두르면 우리가 못 들어가거나 자료를 잃을 수 있습니다.

- **관리자 계정을 끌 때:** 남은 관리자 계정으로 로그인되는지 먼저 확인합니다. 클라우드, 도메인, 메일의 주인이 떠난 사람이나 업체로 되어 있으면 주인부터 바꿉니다.
- **2단계 인증을 켤 때:** 복구 코드를 휴대전화가 아닌 곳에 보관합니다. 휴대전화를 잃어버려도 들어갈 수 있어야 합니다.
- **비밀번호와 키를 바꿀 때:** 그 값을 쓰는 프로그램도 함께 바꾸고, 잘 움직이면 예전 값을 막습니다. 이미 새어 나간 값은 서비스가 잠깐 멈추더라도 바로 막습니다.
- **자료를 암호화한 키를 바꿀 때:** 예전 키로 암호화한 자료나 백업이 남아 있으면 예전 키를 버리지 않습니다. 버리면 다시 열 수 없습니다.
- **원격 접속을 막을 때:** 다른 길로 들어가지는지 먼저 확인합니다. 순서는 [원격접속 안내](../remote-access/README.md)에 있습니다.
- **복구를 시험할 때:** 쓰고 있는 자료 위에 복구하지 않습니다. 백업한 뒤에 들어온 주문이 사라집니다.
- **백업을 지울 수 없게 잠글 때:** 기간을 30일처럼 짧게 시작합니다. 한번 잠그면 그 기간에는 우리도 풀지 못할 수 있습니다.
- **기록을 지울 때:** 거래 기록과 세금 자료처럼 법이 몇 년 동안 보관하라고 정한 것인지 먼저 확인합니다. 해킹이 의심되면 지우지 않습니다.

## 4. 답의 뜻

| 답 | 뜻 | 할 일 | 종료 코드 |
|---|---|---|---|
| 막힘 | 사고로 이어지기 쉬운 상태입니다. | 지금 고칩니다. | 1 |
| 모름 | 답이 없습니다. 모르는 것은 통과로 보지 않습니다. | 확인해서 채웁니다. | 1 |
| 주의 | 당장 막지는 않지만 그냥 두면 문제가 됩니다. | 이번 달 안에 처리할 날을 정합니다. | 0 |
| 점검하지 못했습니다 | 파일을 읽을 수 없거나, 오타, 틀린 형식, 아직 오지 않은 날짜가 있습니다. | 알려 준 곳을 고치고 다시 실행합니다. | 2 |

막힘과 모름이 하나도 없으면 종료 코드는 0입니다. 직원과 계정은 화면에 이름을 보여 주지 않고 목록의 몇 번째인지로 알려 줍니다.

괄호 안의 P 번호는 이 저장소에서 쓰는 문제 번호입니다. 누르면 같은 문제로 난 실제 사고와 막는 방법이 나옵니다.

| 번호 | 문제 |
|---|---|
| [P04](../../docs/KOREA_INCIDENTS_2025_2026.md#p04) | 관리자 화면과 업무 계정이 뚫림 |
| [P05](../../docs/KOREA_INCIDENTS_2025_2026.md#p05) | 원격접속과 VPN |
| [P06](../../docs/KOREA_INCIDENTS_2025_2026.md#p06) | 접속키와 토큰 유출 |
| [P07](../../docs/KOREA_INCIDENTS_2025_2026.md#p07) | 서명키와 인증서 |
| [P10](../../docs/KOREA_INCIDENTS_2025_2026.md#p10) | 내부 직원과 퇴사자 |
| [P11](../../docs/KOREA_INCIDENTS_2025_2026.md#p11) | 위탁업체와 유지보수 업체 |
| [P13](../../docs/KOREA_INCIDENTS_2025_2026.md#p13) | 업데이트하지 않은 서버와 잊힌 서버 |
| [P16](../../docs/KOREA_INCIDENTS_2025_2026.md#p16) | 랜섬웨어와 백업 |
| [P17](../../docs/KOREA_INCIDENTS_2025_2026.md#p17) | 평문 저장과 약한 암호화 |
| [P18](../../docs/KOREA_INCIDENTS_2025_2026.md#p18) | 필요 없는 정보를 오래 보관 |
| [P19](../../docs/KOREA_INCIDENTS_2025_2026.md#p19) | 기록과 탐지 부족 |
| [P20](../../docs/KOREA_INCIDENTS_2025_2026.md#p20) | 늦은 신고와 증거 훼손 |
| [P21](../../docs/KOREA_INCIDENTS_2025_2026.md#p21) | 사람의 실수 |
| [P22](../../docs/KOREA_INCIDENTS_2025_2026.md#p22) | 돈과 가상자산 무단 이체 |
| [P23](../../docs/KOREA_INCIDENTS_2025_2026.md#p23) | 전산실과 서비스 중단 |
| [P24](../../docs/KOREA_INCIDENTS_2025_2026.md#p24) | 기기의 기본 비밀번호 |
| [P27](../../docs/KOREA_INCIDENTS_2025_2026.md#p27) | 보낼 계좌를 속이는 송금 사기 |
| [P32](../../docs/KOREA_INCIDENTS_2025_2026.md#p32) | 긴 중단을 버틸 준비 부족 |
| [P33](../../docs/KOREA_INCIDENTS_2025_2026.md#p33) | 임시 계정과 미뤄 둔 조치 |

## 5. 채운 파일은 이렇게 보관합니다

채운 파일에는 무엇이 어디에 있고 어디가 약한지 모두 적혀 있습니다. 공격자에게는 지도입니다.

- 대표와 담당자만 열 수 있는 폴더에 둡니다. 그 PC는 디스크 암호화를 켭니다(Windows는 BitLocker나 장치 암호화, macOS는 FileVault). 복구 키는 그 PC가 아닌 곳에 보관합니다. 복구 키를 잃으면 PC를 열지 못할 수 있습니다.
- **공개 저장소에 올리지 않습니다.** 단체 대화방, 메일, AI 도구에도 붙여 넣지 않습니다. 실행 결과 화면도 똑같이 다룹니다.
- 비밀번호, 키, 주민등록번호, 고객 이름은 넣지 않습니다. 긴 접속키처럼 보이는 값이 있으면 프로그램이 점검을 멈추지만, 짧은 비밀번호는 알아보지 못합니다.

## 6. 이 점검으로 찾지 못하는 것

- 적은 내용을 그대로 믿습니다. 목록에서 빠진 서버와 계정, 틀리게 적은 답은 찾지 못합니다.
- 날짜만 비교합니다. 한 시간마다 하는 백업이 오늘 아침에 멈춘 것은 알지 못합니다.
- 장소는 글자로만 비교합니다. `사무실`과 `사무실 NAS`는 같은 곳으로 보지만, 같은 건물을 `사무실`과 `본사`로 적으면 다른 곳으로 봅니다.
- 정한 기한이 알맞은지는 보지 않습니다. 키를 10년마다 바꾸기로 적으면 그대로 믿습니다.
- 인터넷에 열려 있지 않은 기기는 업데이트가 늦어도 알리지 않습니다.
- 암호화는 주민등록번호만 확인합니다. 여권번호, 카드번호, 계좌번호도 법에 따라 암호화해야 할 수 있습니다.
- 막힘과 모름이 없어도 안전하다는 뜻은 아닙니다. 챙길 것을 잊지 않았다는 뜻입니다.

## 사고가 났다면

이 점검은 멈추고 [첫 1시간 순서](INCIDENT_NOTICE.md#2-첫-1시간)를 따릅니다. 누구에게 몇 시간 안에 알려야 하는지는 [CISO 플레이북 4장](../../docs/CISO_PLAYBOOK_BILINGUAL.md#4-15-minute-incident-response-ir--72-hour-pipckisa-checklist)에 있습니다.

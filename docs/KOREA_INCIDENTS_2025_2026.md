<!-- 자동으로 만든 문서입니다. 직접 고치지 마세요. docs/KOREA_INCIDENTS_2025_2026.json 를 고치고 node tools/incident_map.js --write 를 실행하세요. -->
# 한국 침해사고 2025~2026: 문제와 대비책

최근 한국에서 알려진 사고 273건(사고 261건, 당국의 권고 9건, 연구·조사 발표 2건, 공격자의 주장만 있음 1건)에서 **무엇이 잘못됐는지** 모으고, 그 문제를 줄이는 코드와 문서가 **이 저장소의 어디에 있는지** 연결했습니다. 대비책이 모자라면 모자란다고, 모르면 모른다고 적었습니다.

- 기준일: 2027-01-02
- 사고 하나하나의 내용과 출처: [2027년에 알려진 3건](korea/2027.md), [2026년에 알려진 193건](korea/2026.md), [2025년까지 알려진 77건](korea/2025.md)
- 당국이 조사해 처분한 결정 88건: [개인정보보호위원회 결정 목록](KOREA_DECISIONS_2025_2026.md). 한 줄씩 적었습니다.
- 다른 나라의 사고 244건: [원어 요약과 한국어 번역](WORLD_INCIDENTS_2025_2026.md). 세 목록은 같은 문제 번호를 씁니다.
- 작성: Claude Opus 5.6(Anthropic이 만든 AI)이 공개된 보도와 공식 발표를 검색해 정리했다. 사람의 검토를 거치기 전의 초안이다.
- **대비책이 "있음"이라는 말은 그 사고를 막을 수 있었다는 뜻이 아닙니다.** 같은 종류의 문제를 줄이는 코드나 문서가 여기에 있다는 뜻입니다.
- 사실과 다른 내용이 있으면 이슈로 알려 주세요. 출처를 확인해 고칩니다.

> **English summary.** This page maps publicly reported security incidents in Korea (2025–2026) to what went wrong and to the code or template in this repository that addresses it. Every incident lists its sources and whether each cause was confirmed by the authorities, stated by the company, only reported, or only claimed. Where there is no good answer, the page says so. The data is in [KOREA_INCIDENTS_2025_2026.json](KOREA_INCIDENTS_2025_2026.json).

## 1. 작은 회사가 먼저 할 일

보안 담당자가 없어도 위에서부터 하나씩 하면 됩니다. 이 목록의 사고에서 자주 나온 문제와 바로 할 수 있는 일을 기준으로 골랐습니다.

1. **밖에서 무엇이 보이는지 확인한다** ([P04](#p04), [P05](#p05), [P14](#p14))<br>Python이 처음이면 [실행하는 법](../templates/sme-ops/TOOLS.md)부터 본다. 우리 주소를 적은 파일을 만들고 `python reference/ops-python/outside_check.py 점검할주소.json`을 실행한다. 관리자 화면, 설정 파일, 백업 파일이 로그인 없이 열리면 그것부터 닫는다. 서버에 들어갈 수 있으면 `python reference/ops-python/web_folder_check.py 홈페이지폴더`로 폴더 안에 남은 DB 사본과 압축 파일도 찾는다.
2. **코드에 적힌 키를 찾아 바꾼다** ([P06](#p06))<br>`python reference/ops-python/secret_scan.py files 소스폴더`와 `python reference/ops-python/secret_scan.py history 소스폴더`를 실행한다. 두 번째 명령은 예전 커밋까지 본다. 나온 키는 지우기만 하지 말고 폐기한 뒤 새로 발급한다.
3. **업체와 퇴사자에게 남은 권한을 끊는다** ([P10](#p10), [P11](#p11), [P13](#p13), [P33](#p33))<br>[목록 예시](../templates/sme-ops/inventory.example.json)를 복사해 우리 회사 내용으로 채우고 `python reference/ops-python/sme_ops_check.py 목록.json`을 실행한다. 끝나는 날이 지난 임시 계정도 함께 찾는다. 달마다 한 번 반복한다.
4. **관리자 화면과 회사 메일에 2단계 인증을 켠다** ([P04](#p04), [P08](#p08), [P09](#p09))<br>돈이 들지 않는 경우가 많고, 비밀번호가 새어도 바로 들어오지 못한다. 직원용 점검표는 [여기](../templates/sme-ops/STAFF_AND_SAAS.md)에 있다.
5. **계좌가 바뀌었다는 연락은 전부터 알던 번호로 확인한다** ([P27](#p27), [P28](#p28))<br>[붙여 두는 한 장](../templates/sme-ops/PAYMENT_FRAUD.md)을 뽑아 돈을 보내는 사람 옆에 붙인다. 비밀번호를 초기화해 달라는 전화도 [같은 방법](../templates/sme-ops/IDENTITY_CHECK.md)으로 확인한다.
6. **백업 하나를 떼어 놓고 한 번 되돌려 본다** ([P16](#p16), [P23](#p23))<br>되돌려 보지 않은 백업은 있는지 없는지 모르는 백업이다. 평소에 `python reference/ops-python/file_integrity.py baseline`으로 파일 목록을 만들어 두면, 되돌린 파일이 그때와 같은지 `check`로 비교할 수 있다.
7. **계정 두 개로 남의 정보가 열리는지 시험한다** ([P01](#p01))<br>A의 주문이나 글 주소를 복사해 B로 로그인한 창에 붙여 넣는다. 열리면 [주인을 확인하는 코드](../reference/backend-node/objectAccess.js)를 넣는다. 그다음부터는 [시험 도구](../reference/ops-python/two_account_check.py)로 날마다 확인한다.
8. **필요 없는 개인정보를 지운다** ([P18](#p18))<br>없는 정보는 유출되지 않는다. 탈퇴한 회원, 옛 사이트, 끝난 행사의 자료부터 본다. 얼마나 보관해야 하는지와 지우는 순서는 [보관 기간 표](../templates/sme-ops/KEEP_AND_DELETE.md)에 있다.
9. **신고할 곳과 안내문 초안을 종이로 뽑아 둔다** ([P20](#p20), [P32](#p32))<br>[초안](../templates/sme-ops/INCIDENT_NOTICE.md)의 1장을 채운다. 침해사고는 알게 된 때부터 24시간, 개인정보 유출은 72시간 안에 알려야 한다. [개인정보위가 처분한 결정](KOREA_DECISIONS_2025_2026.md)에서 가장 많이 나온 문제는 늦거나 빠진 통지와 신고다. 메일과 메신저가 멈춘 날 쓸 전화번호 목록도 [계획표](../templates/sme-ops/OUTAGE_PLAN.md)에 적어 함께 뽑는다. 공공기관에서 받을 수 있는 점검과 도움은 [여기](../templates/sme-ops/FREE_HELP.md)에 모았다.

## 2. 문제와 대비책 한눈에 보기

한국에서 사고가 많은 문제부터 적었습니다. 한 사고에 문제가 여러 개일 수 있어 합계는 사고 수보다 많습니다. "결정"은 개인정보보호위원회가 조사해 처분한 결정의 수이며, 한국 사고와 일부 겹칩니다.

| 문제 | 한국 | 해외 | 결정 | 대비책 | 어디에 있나 |
|---|---:|---:|---:|---|---|
| [P19](#p19) 기록과 탐지 부족 | 63 | 60 | 23 | 있음 | [`auditChain.js`](../reference/backend-node/auditChain.js), [`bulkReadGuard.js`](../reference/backend-node/bulkReadGuard.js), [`access_log_review.py`](../reference/ops-python/access_log_review.py), [`ALERT_DUTY.md`](../templates/sme-ops/ALERT_DUTY.md) |
| [P11](#p11) 위탁업체와 유지보수 업체 | 57 | 83 | 6 | 일부 | [`VENDOR_CLAUSES.md`](../templates/sme-ops/VENDOR_CLAUSES.md), [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py), [`remote-access/README.md`](../templates/remote-access/README.md) |
| [P04](#p04) 관리자 화면과 업무 계정이 뚫림 | 51 | 48 | 16 | 있음 | [`adminGate.js`](../reference/backend-node/adminGate.js), [`loginGuard.js`](../reference/backend-node/loginGuard.js), [`outside_check.py`](../reference/ops-python/outside_check.py), [`twoPersonApproval.js`](../reference/backend-node/twoPersonApproval.js), [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) |
| [P18](#p18) 필요 없는 정보를 오래 보관 | 47 | 37 | 8 | 있음 | [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py), [`retention_cleanup.py`](../reference/ops-python/retention_cleanup.py), [`KEEP_AND_DELETE.md`](../templates/sme-ops/KEEP_AND_DELETE.md), [`VENDOR_CLAUSES.md`](../templates/sme-ops/VENDOR_CLAUSES.md) |
| [P20](#p20) 늦은 신고와 증거 훼손 | 44 | 10 | 45 | 있음 | [`INCIDENT_NOTICE.md`](../templates/sme-ops/INCIDENT_NOTICE.md), [`ALERT_DUTY.md`](../templates/sme-ops/ALERT_DUTY.md), [`OVERSEAS_CUSTOMER_NOTICE.md`](../templates/sme-ops/OVERSEAS_CUSTOMER_NOTICE.md), [`CISO_PLAYBOOK_BILINGUAL.md`](../docs/CISO_PLAYBOOK_BILINGUAL.md), [`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) |
| [P01](#p01) 남의 정보가 열리는 조회 기능 | 37 | 13 | 11 | 있음 | [`objectAccess.js`](../reference/backend-node/objectAccess.js), [`bulkReadGuard.js`](../reference/backend-node/bulkReadGuard.js), [`two_account_check.py`](../reference/ops-python/two_account_check.py), [`postgres-open-check.sql`](../templates/sme-ops/postgres-open-check.sql) |
| [P16](#p16) 랜섬웨어와 백업 | 31 | 38 | 5 | 일부 | [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py), [`file_integrity.py`](../reference/ops-python/file_integrity.py), [`INCIDENT_NOTICE.md`](../templates/sme-ops/INCIDENT_NOTICE.md), [`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md), [`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) |
| [P17](#p17) 평문 저장과 약한 암호화 | 30 | 14 | 19 | 있음 | [`dataAtRest.js`](../reference/backend-node/dataAtRest.js), [`logMask.js`](../reference/backend-node/logMask.js), [`security_gateway.py`](../reference/backend-python-fastapi/security_gateway.py), [`objectAccess.js`](../reference/backend-node/objectAccess.js) |
| [P06](#p06) 접속키와 토큰 유출 | 24 | 36 | 0 | 있음 | [`secret_scan.py`](../reference/ops-python/secret_scan.py), [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py), [`inventory.example.json`](../templates/sme-ops/inventory.example.json), [`logMask.js`](../reference/backend-node/logMask.js), [`APP_BEFORE_RELEASE.md`](../templates/sme-ops/APP_BEFORE_RELEASE.md) |
| [P02](#p02) SQL 삽입 | 20 | 8 | 1 | 일부 | [`sql_injection_check.py`](../reference/ops-python/sql_injection_check.py), [`security_gateway.py`](../reference/backend-python-fastapi/security_gateway.py), [`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md) |
| [P14](#p14) 공개 설정 실수 | 19 | 13 | 9 | 있음 | [`outside_check.py`](../reference/ops-python/outside_check.py), [`outside-check.example.json`](../templates/sme-ops/outside-check.example.json), [`web_folder_check.py`](../reference/ops-python/web_folder_check.py), [`reverse-proxy-hardened.conf`](../templates/nginx/reverse-proxy-hardened.conf), [`leftover-files.htaccess`](../templates/apache/leftover-files.htaccess), [`leftover-files.web.config`](../templates/iis/leftover-files.web.config), [`postgres-open-check.sql`](../templates/sme-ops/postgres-open-check.sql) |
| [P13](#p13) 업데이트하지 않은 서버와 잊힌 서버 | 15 | 39 | 4 | 일부 | [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py), [`inventory.example.json`](../templates/sme-ops/inventory.example.json), [`RETIRE_AND_DISPOSE.md`](../templates/sme-ops/RETIRE_AND_DISPOSE.md), [`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md), [`CCTV_AND_DEVICES.md`](../templates/sme-ops/CCTV_AND_DEVICES.md) |
| [P15](#p15) 웹셸과 오래 숨은 악성코드 | 14 | 12 | 7 | 일부 | [`uploadGuard.js`](../reference/backend-node/uploadGuard.js), [`uploads-no-exec.conf`](../templates/nginx/uploads-no-exec.conf), [`file_integrity.py`](../reference/ops-python/file_integrity.py), [`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) |
| [P21](#p21) 사람의 실수 | 14 | 3 | 29 | 일부 | [`publish_check.py`](../reference/ops-python/publish_check.py), [`twoPersonApproval.js`](../reference/backend-node/twoPersonApproval.js) |
| [P34](#p34) 확인 단계를 건너뛰는 결함 | 10 | 5 | 3 | 있음 | [`confirmedAction.js`](../reference/backend-node/confirmedAction.js), [`two_account_check.py`](../reference/ops-python/two_account_check.py) |
| [P08](#p08) 직원 PC 감염과 사칭 | 9 | 33 | 2 | 일부 | [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md), [`IDENTITY_CHECK.md`](../templates/sme-ops/IDENTITY_CHECK.md), [`received_folder_check.py`](../reference/ops-python/received_folder_check.py), [`supply-chain/README.md`](../templates/supply-chain/README.md) |
| [P31](#p31) 연결해 둔 서비스가 뚫려 우리에게 번짐 | 9 | 16 | 1 | 일부 | [`CONNECTED_SERVICES.md`](../templates/sme-ops/CONNECTED_SERVICES.md), [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) |
| [P05](#p05) 원격접속과 VPN | 8 | 23 | 2 | 일부 | [`sshd-hardened.conf`](../templates/remote-access/sshd-hardened.conf), [`remote-access/README.md`](../templates/remote-access/README.md), [`outside_check.py`](../reference/ops-python/outside_check.py), [`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md) |
| [P22](#p22) 돈과 가상자산 무단 이체 | 8 | 10 | 0 | 일부 | [`twoPersonApproval.js`](../reference/backend-node/twoPersonApproval.js), [`payeeGuard.js`](../reference/backend-node/payeeGuard.js), [`stopSwitch.js`](../reference/backend-node/stopSwitch.js), [`confirmedAction.js`](../reference/backend-node/confirmedAction.js) |
| [P33](#p33) 임시 계정과 미뤄 둔 조치 | 7 | 10 | 2 | 일부 | [`RETIRE_AND_DISPOSE.md`](../templates/sme-ops/RETIRE_AND_DISPOSE.md), [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) |
| [P03](#p03) 다른 곳에서 유출된 비밀번호로 로그인 시도 | 6 | 6 | 2 | 있음 | [`loginGuard.js`](../reference/backend-node/loginGuard.js) |
| [P32](#p32) 긴 중단을 버틸 준비 부족 | 5 | 32 | 0 | 일부 | [`OUTAGE_PLAN.md`](../templates/sme-ops/OUTAGE_PLAN.md), [`stopSwitch.js`](../reference/backend-node/stopSwitch.js) |
| [P10](#p10) 내부 직원과 퇴사자 | 5 | 9 | 3 | 일부 | [`bulkReadGuard.js`](../reference/backend-node/bulkReadGuard.js), [`auditChain.js`](../reference/backend-node/auditChain.js), [`access_log_review.py`](../reference/ops-python/access_log_review.py), [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) |
| [P28](#p28) 본인 확인이 약한 초기화와 상담 창구 | 5 | 8 | 5 | 있음 | [`IDENTITY_CHECK.md`](../templates/sme-ops/IDENTITY_CHECK.md), [`accountRecovery.js`](../reference/backend-node/accountRecovery.js) |
| [P07](#p07) 서명키와 인증서 | 5 | 5 | 0 | 일부 | [`signingKeyRing.js`](../reference/backend-node/signingKeyRing.js) |
| [P12](#p12) 개발 도구, 패키지, 업데이트 | 4 | 15 | 0 | 일부 | [`supply-chain/README.md`](../templates/supply-chain/README.md), [`npmrc.example`](../templates/supply-chain/npmrc.example), [`dependabot.example.yml`](../templates/supply-chain/dependabot.example.yml), [`lockfile_check.py`](../reference/ops-python/lockfile_check.py), [`received_folder_check.py`](../reference/ops-python/received_folder_check.py), [`security_gateway.py`](../reference/backend-python-fastapi/security_gateway.py), [`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) |
| [P25](#p25) AI 도구 | 4 | 4 | 0 | 일부 | [`FE_MASTER_PROMPT.md`](../templates/vibe-coding/FE_MASTER_PROMPT.md), [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md), [`outside_check.py`](../reference/ops-python/outside_check.py), [`secret_scan.py`](../reference/ops-python/secret_scan.py), [`received_folder_check.py`](../reference/ops-python/received_folder_check.py), [`APP_BEFORE_RELEASE.md`](../templates/sme-ops/APP_BEFORE_RELEASE.md), [`postgres-open-check.sql`](../templates/sme-ops/postgres-open-check.sql) |
| [P24](#p24) 기기의 기본 비밀번호 | 4 | 3 | 0 | 일부 | [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py), [`outside_check.py`](../reference/ops-python/outside_check.py), [`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md), [`CCTV_AND_DEVICES.md`](../templates/sme-ops/CCTV_AND_DEVICES.md) |
| [P36](#p36) 고객에게 우리 회사를 사칭 | 3 | 9 | 1 | 일부 | [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md), [`OVERSEAS_CUSTOMER_NOTICE.md`](../templates/sme-ops/OVERSEAS_CUSTOMER_NOTICE.md), [`mail_domain_check.py`](../reference/ops-python/mail_domain_check.py), [`twoPersonApproval.js`](../reference/backend-node/twoPersonApproval.js) |
| [P29](#p29) 결제 화면과 홈페이지 스크립트 변조 | 3 | 8 | 0 | 있음 | [`page_script_check.py`](../reference/ops-python/page_script_check.py), [`checkout-csp.conf`](../templates/nginx/checkout-csp.conf), [`IsolatedSecureFrame.jsx`](../reference/frontend-react/IsolatedSecureFrame.jsx), [`file_integrity.py`](../reference/ops-python/file_integrity.py) |
| [P23](#p23) 전산실과 서비스 중단 | 2 | 6 | 0 | 일부 | [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py), [`OUTAGE_PLAN.md`](../templates/sme-ops/OUTAGE_PLAN.md), [`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) |
| [P26](#p26) 휴대전화 인증과 소액결제 | 2 | 3 | 0 | 일부 | [`adminGate.js`](../reference/backend-node/adminGate.js), [`loginGuard.js`](../reference/backend-node/loginGuard.js) |
| [P35](#p35) 종이 서류와 버린 저장장치 | 2 | 3 | 5 | 일부 | [`RETIRE_AND_DISPOSE.md`](../templates/sme-ops/RETIRE_AND_DISPOSE.md) |
| [P30](#p30) 한도 없는 AI 에이전트와 AI 키 | 1 | 13 | 0 | 일부 | [`agentGuard.js`](../reference/backend-node/agentGuard.js), [`stopSwitch.js`](../reference/backend-node/stopSwitch.js), [`secret_scan.py`](../reference/ops-python/secret_scan.py), [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md) |
| [P27](#p27) 보낼 계좌를 속이는 송금 사기 | 1 | 10 | 0 | 있음 | [`PAYMENT_FRAUD.md`](../templates/sme-ops/PAYMENT_FRAUD.md), [`payeeGuard.js`](../reference/backend-node/payeeGuard.js), [`mail_domain_check.py`](../reference/ops-python/mail_domain_check.py) |
| [P09](#p09) 클라우드 서비스(SaaS) 권한을 속여 얻기 | 1 | 2 | 1 | 일부 | [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md) |
| [P99](#p99) 원인이 공개되지 않음 | 84 | 35 | 4 | 모름 | 원인을 모르므로 적을 수 없음 |

- **있음**: 주된 경로를 막거나 찾는 코드(시험 통과) 또는 바로 쓸 수 있는 문서가 이 저장소에 있다
- **일부**: 점검표와 설정 예시만 있거나, 코드가 문제의 일부만 다룬다
- **없음**: 이 저장소에 대비책이 없다
- **모름**: 무엇이 대비책인지 Opus 5.6도 모른다

### 업종별로 많았던 문제

우리와 비슷한 회사에서 많았던 문제부터 확인하세요. 한국과 해외의 사고를 합쳐 가장 많은 세 가지를 적었습니다.

| 업종 | 한국 | 해외 | 많았던 문제 |
|---|---:|---:|---|
| 쇼핑몰과 판매 | 39 | 34 | [P11](#p11) 위탁업체와 유지보수 업체 17건, [P18](#p18) 필요 없는 정보를 오래 보관 14건, [P19](#p19) 기록과 탐지 부족 14건 |
| 작은 서비스업과 단체 | 24 | 15 | [P04](#p04) 관리자 화면과 업무 계정이 뚫림 13건, [P11](#p11) 위탁업체와 유지보수 업체 11건, [P20](#p20) 늦은 신고와 증거 훼손 10건 |
| IT 업체, 소프트웨어, 클라우드 | 34 | 60 | [P11](#p11) 위탁업체와 유지보수 업체 52건, [P06](#p06) 접속키와 토큰 유출 27건, [P19](#p19) 기록과 탐지 부족 20건 |
| 병원과 의료 | 12 | 20 | [P11](#p11) 위탁업체와 유지보수 업체 12건, [P19](#p19) 기록과 탐지 부족 10건, [P04](#p04) 관리자 화면과 업무 계정이 뚫림 8건 |
| 학교와 교육 | 27 | 11 | [P19](#p19) 기록과 탐지 부족 13건, [P04](#p04) 관리자 화면과 업무 계정이 뚫림 11건, [P11](#p11) 위탁업체와 유지보수 업체 10건 |
| 금융과 결제 | 22 | 25 | [P11](#p11) 위탁업체와 유지보수 업체 12건, [P19](#p19) 기록과 탐지 부족 11건, [P01](#p01) 남의 정보가 열리는 조회 기능 8건 |
| 가상자산 | 3 | 5 | [P22](#p22) 돈과 가상자산 무단 이체 6건, [P06](#p06) 접속키와 토큰 유출 3건, [P08](#p08) 직원 PC 감염과 사칭 2건 |
| 제조와 건설 | 13 | 8 | [P16](#p16) 랜섬웨어와 백업 9건, [P32](#p32) 긴 중단을 버틸 준비 부족 6건, [P04](#p04) 관리자 화면과 업무 계정이 뚫림 5건 |
| 교통, 물류, 여행, 여가 | 6 | 15 | [P11](#p11) 위탁업체와 유지보수 업체 7건, [P18](#p18) 필요 없는 정보를 오래 보관 5건, [P04](#p04) 관리자 화면과 업무 계정이 뚫림 4건 |
| 채용과 인사 | 5 | 1 | [P04](#p04) 관리자 화면과 업무 계정이 뚫림 2건, [P17](#p17) 평문 저장과 약한 암호화 2건, [P18](#p18) 필요 없는 정보를 오래 보관 2건 |
| 콘텐츠, 언론, 커뮤니티 | 17 | 4 | [P18](#p18) 필요 없는 정보를 오래 보관 7건, [P04](#p04) 관리자 화면과 업무 계정이 뚫림 6건, [P20](#p20) 늦은 신고와 증거 훼손 4건 |
| 통신 | 7 | 6 | [P19](#p19) 기록과 탐지 부족 5건, [P20](#p20) 늦은 신고와 증거 훼손 4건, [P26](#p26) 휴대전화 인증과 소액결제 4건 |
| 전기, 가스, 수도 | 1 | 6 | [P19](#p19) 기록과 탐지 부족 3건, [P08](#p08) 직원 PC 감염과 사칭 2건, [P11](#p11) 위탁업체와 유지보수 업체 2건 |
| 공공기관 | 30 | 18 | [P19](#p19) 기록과 탐지 부족 19건, [P01](#p01) 남의 정보가 열리는 조회 기능 8건, [P04](#p04) 관리자 화면과 업무 계정이 뚫림 7건 |
| 보안 회사 | 2 | 3 | [P06](#p06) 접속키와 토큰 유출 3건, [P08](#p08) 직원 PC 감염과 사칭 2건, [P13](#p13) 업데이트하지 않은 서버와 잊힌 서버 2건 |
| 여러 업종과 그 밖 | 31 | 13 | [P14](#p14) 공개 설정 실수 7건, [P19](#p19) 기록과 탐지 부족 7건, [P04](#p04) 관리자 화면과 업무 계정이 뚫림 6건 |

## 3. 문제별 설명

### <a id="p01"></a>P01 남의 정보가 열리는 조회 기능

주소나 요청에 든 번호만 바꾸면 다른 사람의 주문, 이력서, 진료 기록이 보인다. 서버가 로그인했는지만 보고 그 정보의 주인인지는 확인하지 않을 때 생긴다. 화면에는 보이지 않는 전화번호와 주소를 서버가 함께 보내는 경우도 있다.

**먼저 할 일**

- 계정 두 개를 만들어, A의 주문 주소를 B로 로그인해 열어 본다. 보이면 이 문제다. 점검 도구로 날마다 시험할 수 있다.
- 조회, 수정, 삭제, 내려받기가 모두 주인을 확인하는 함수 하나를 거치게 한다.
- 화면에서 가리는 것으로는 부족하다. 서버가 그 화면에 필요한 항목만 보내게 한다.
- 로그인 없이 쓰는 조회 화면(배송, 예약, 적립)은 번호 하나로 열리지 않게 한다. 전화번호 뒷자리 같은 것을 하나 더 묻고, 한 곳에서 번호를 여러 개 넣어 보면 막는다.
- 주소에 쓰는 번호는 1, 2, 3처럼 이어지지 않는 임의의 값으로 바꾼다. 이것만으로 주인 확인을 대신하지는 못한다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제6조 제3항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 개인정보가 홈페이지 등에서 권한 없는 사람에게 공개되거나 유출되지 않게 조치해야 한다.

**이 저장소의 대비책: 있음**

- [`objectAccess.js`](../reference/backend-node/objectAccess.js) `createObjectGate`: 주인이 아니면 "없음"으로 답한다
- [`objectAccess.js`](../reference/backend-node/objectAccess.js) `newPublicId`: 추측할 수 없는 번호를 만든다
- [`bulkReadGuard.js`](../reference/backend-node/bulkReadGuard.js) `createBulkReadGuard`: 번호를 차례로 바꿔 긁어 가는 조회를 막는다. 로그인 없이 쓰는 조회 화면에도 쓸 수 있다
- [`two_account_check.py`](../reference/ops-python/two_account_check.py) `belongs_to_a`: 계정 두 개로 남의 주소를 열어 보고 거절되는지 시험한다
- [`objectAccess.js`](../reference/backend-node/objectAccess.js) `createFieldView`: 화면마다 정해 둔 항목만 보낸다. 목록에 없는 항목은 나가지 않는다
- [`two_account_check.py`](../reference/ops-python/two_account_check.py) `def judge_shared`: 화면에 보이지 않는 전화번호나 주소를 서버가 함께 보내는지 시험한다
- [`postgres-open-check.sql`](../templates/sme-ops/postgres-open-check.sql) `로그인만 묻는 규칙`: Supabase에서 가입한 사람이면 남의 줄까지 보이는 DB 규칙을 찾는다. 조건을 틀리게 적은 규칙은 찾지 못할 수 있다
- 모자란 점: 시험 도구는 적어 준 주소를 열어 보기만 한다. 수정과 삭제에서 주인 확인이 빠진 곳은 따로 시험해야 한다. Supabase의 DB 규칙은 SQL 파일이 고치기와 지우기까지 읽어 보지만, 실제로 시험하지는 않는다.
- **Opus 5.6도 모르는 것:** 주인 확인이 빠진 곳을 하나도 놓치지 않고 찾아 주는 자동 도구가 있는지.

<details><summary>관련 사고: 한국 37건, 해외 13건</summary>

- [개인정보보호위원회 결정 11건](KOREA_DECISIONS_2025_2026.md#p01)
- 2026-12-31 [소노인터내셔널 예약정보 노출](korea/2026.md#sono-international-2026-permission)
- 2026-12-30 [권한을 확인하지 않는 API로 회원정보 대량 조회](korea/2026.md#kisa-2026-h2-api-authorization)
- 2026-12-30 [렛유인 회원관리 기능을 통한 회원 명단 유출](korea/2026.md#letuin-2026-member-list)
- 2026-12-29 [글로우픽 프로필 페이지의 개인정보 자동 수집](korea/2026.md#glowpick-2026-profile-api)
- 2026-12-26 [기프트코인 옛 관리자 계정과 회원 검색 기능 악용](korea/2026.md#giftcoin-2026-old-admin)
- 2026-12-24 [델 보증 포털 API 유출 제재](korea/2026.md#dell-korea-2024-api)
- 2026-12-24 [배송관리 앱 오류 기록에 남은 주소와 공동현관 정보 유출](korea/2026.md#fleetune-2026-delivery-error-logs)
- 2026-12-17 [콴다 시험 대비 자료·내부 도구·테스트 서버에서 회원정보 유출](korea/2026.md#qanda-2026-test-server)
- 2026-12-14 [법무부 출입국 홈페이지 3곳 외국인 정보 유출](korea/2026.md#moj-2026-immigration-portals)
- 2026-12-11 [강남언니 상담 내역 유출, 7월에도 있었던 사실이 12월에 확인](korea/2026.md#gangnamunni-2026-consult-api)
- 2026-12-11 [머스트잇 판매자 주민등록번호 노출 가능성](korea/2026.md#mustit-2026-seller-rrn)
- 2026-12-10 [사법정보공개포털, 공개하지 않는 판례가 우회 경로로 열람됨](korea/2026.md#court-precedent-2026-hidden-judgments)
- 2026-12-10 [코웨이 판매인용 모바일 주문 시스템 유출](korea/2026.md#coway-2026-sales-app)
- 2026-12-09 [KISA 침해사고 급증 기업 점검 권고](korea/2026.md#kisa-2026-credential-api-advisory)
- 2026-12-08 [현대카드 적립률 조회 화면으로 가맹점주 정보 유출](korea/2026.md#hyundaicard-2026-merchant-lookup)
- 2026-12-07 [1대1 문의 글의 비밀번호를 대입해 고객 문의 3만 6천 건 유출](korea/2026.md#kgmobile-2026-inquiry-password)
- 2026-12-02 [모바일 청첩장 페이지 대량 수집으로 혼주 연락처와 계좌번호 유출](korea/2026.md#barun-2026-mobile-invitations)
- 2026-12-01 [페이소프트 정기결제 동의서 이미지 유출](korea/2026.md#paysoft-2026-consent-images)
- 2026-11-30 [굿닥 병원 예약관리 API 유출](korea/2026.md#goodoc-2026-api-auth)
- 2026-11-28 [인터넷우체국 배달장소 변경 서비스 유출](korea/2026.md#korea-post-2026-delivery-change)
- 2026-11-16 [보험중개사 두 곳의 단체보험 청구 시스템 유출](korea/2026.md#lk-hws-insurance-brokers-2026)
- 2026-10-29 [다우오피스 그룹웨어 취약점 악용](korea/2026.md#daouoffice-2026-groupware-zero-day)
- 2026-10-14 [금융회사 16곳 연쇄 침해](korea/2026.md#finance-16-firms-2026-chain)
- 2026-10-06 [대형 교회 두 곳의 업무 시스템 침해와 교인 정보 유출 정황](korea/2026.md#two-churches-2026-linked-systems)
- 2026-09-06 [위버스 결제 정보 기능을 통한 42만 계정 구매 내역 유출](korea/2026.md#weverse-2026-payment-api)
- 2026-08-30 [29CM 주문 조회 기능과 입점사 시스템에서 정보 유출](korea/2026.md#29cm-2026-order-api-otp)
- 2026-06 [모두의 창업 플랫폼 API 정보 노출](korea/2026.md#modoo-startup-2026-api)
- 2026-04-23 [금릉공원묘원 관리비 조회 페이지 값 변조](korea/2026.md#geumneung-cemetery-parameter-tampering)
- 2026-01-30 [서울 따릉이 회원정보 유출](korea/2026.md#seoul-bike-2024-leak)
- 2025-06-30 [써브웨이 온라인 주문정보 노출](korea/2025.md#subway-korea-2025-order-url)
- 2025-06-26 [머스트잇 인증 없는 API로 회원정보 유출](korea/2025.md#mustit-2025-open-api)
- 2025-06-12 [이화여대 통합행정시스템 유출](korea/2025.md#ewha-2024-admin-system)
- 2025-06-12 [전북대 학사시스템 32만 명 유출](korea/2025.md#jbnu-2024-password-reset)
- 2025-06-12 [머크 신규 서비스 이용자 혼동](korea/2025.md#merck-korea-2025-identity-mixup)
- 2025-06 [한국연구재단 JAMS 회원정보 유출](korea/2025.md#nrf-jams-2025-password-reset)
- 2025-06 [한국파파존스 주문정보 노출](korea/2025.md#papajohns-korea-2025-order-exposure)
- 2025-06 [텔루스 관리자 권한 확인 누락](korea/2025.md#telus-2023-missing-admin-check)
- 2026-12-07 [세이부: 앱용 회원 조회 기능을 밖에서 직접 호출](world/JAPAN.md#seibu-prince-club-2026-app-lookup) (일본)
- 2026-11-16 [미쓰모아: 다른 곳에서 얻은 비밀번호로 들어와 일정 기능 결함까지](world/JAPAN.md#meetsmore-2026-stuffing-then-schedule-flaw) (일본)
- 2026-11-16 [아일랜드 신용조합, 조합원 로그인 하나로 접근한 송금 상대 정보](world/UK_IRELAND.md#wellington-it-2026-credit-unions) (아일랜드)
- 2026-11-12 [주소 숫자만 바꾸면 남의 검사 결과가 보인 영상의학 센터](world/EUROPE.md#matera-radiology-2026-report-links) (이탈리아)
- 2026-11-02 [러버블로 만든 앱 수천 개가 로그인 없이 자료를 보여 준 사실을 밝힌 조사](world/WORLDWIDE.md#lovable-2026-open-databases) (여러 나라)
- 2026-10-13 [NICT 주의보: 앱을 분석해 서버를 노리는 공격](world/JAPAN.md#nict-2026-app-to-backend-advisory) (일본)
- 2026-03-25 [주소만 바꾸면 남의 자료가 열린 덴마크 의료 데이터베이스 벌금](world/EUROPE.md#region-syddanmark-2026-url-access) (덴마크)
- 2026-03-16 [기업등록소, 로그인하면 남의 회사 기록도 열렸다](world/UK_IRELAND.md#companies-house-2026-webfiling-defect) (영국)
- 2026-03-12 [은행 앱에 남의 거래 내역이 보였다](world/UK_IRELAND.md#lloyds-2026-app-update) (영국)
- 2026-01 [매니지 마이 헬스, 환자 계정 하나로 수천 명의 문서가 열림](world/ASIA_OCEANIA_AFRICA.md#manage-my-health-2025-patient-portal) (뉴질랜드)
- 2025-12 [700크레딧, 7월에 해킹된 연동 업체가 알리지 않았다고 설명](world/AMERICAS.md#700credit-2025-partner-api) (미국)
- 2025-10-14 [자동차보험사 8곳, 친절한 자동 입력 기능이 면허번호를 내줬다](world/AMERICAS.md#ny-car-insurers-2025-prefill) (미국)
- 2025-09-16 [광둥 보험대리점, 주소의 번호만 바꾸면 남의 자료가 보임](world/ASIA_OCEANIA_AFRICA.md#cac-2025-insurance-agency-url-id) (중국)

</details>

### <a id="p02"></a>P02 SQL 삽입

검색창이나 주소에 넣은 글자가 데이터베이스 명령으로 실행되어 회원정보가 통째로 빠져나간다.

**먼저 할 일**

- 점검 도구로 소스 폴더에서 의심스러운 줄을 찾는다.
- 값은 SQL 문장에 이어 붙이지 않고 `?`나 `:이름` 자리로 따로 넘긴다.
- 웹 프로그램이 쓰는 DB 계정에서 필요 없는 권한(테이블 삭제, 파일 읽기·쓰기, 다른 DB 조회)을 뺀다.
- 쓰지 않는 옛 페이지와 게시판은 내린다.
- 웹 방화벽(홈페이지 공격을 막는 장치)을 쓰면 정말 막고 있는지 업체에 묻는다. 기록만 하고 통과시키는 설정도 있다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제6조 제1항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 접속한 주소를 분석해 유출 시도를 찾아내고 대응해야 한다.

**이 저장소의 대비책: 일부**

- [`sql_injection_check.py`](../reference/ops-python/sql_injection_check.py) `def scan_source`: 글자를 이어 붙여 만든 SQL을 찾는다(Python, JS, Java, JSP, Kotlin, C#, PHP, ASP, MyBatis)
- [`security_gateway.py`](../reference/backend-python-fastapi/security_gateway.py) `def escape_sql_like`: 검색어의 %와 _를 글자로 취급하게 한다
- [`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md) `## 1. ERP 서버: 업체에 보낼 질문`: ERP 데이터베이스가 윈도우 명령을 실행하지 못하게 업체에 묻는 질문
- 모자란 점: 점검 도구는 의심스러운 줄을 골라 줄 뿐이다. 저장 프로시저 안의 SQL이나 여러 파일을 거쳐 만들어지는 문장은 놓칠 수 있다.

<details><summary>관련 사고: 한국 20건, 해외 8건</summary>

- [개인정보보호위원회 결정 1건](KOREA_DECISIONS_2025_2026.md#p02)
- 2026-12-30 [ERP 서버가 공격받은 지 하루 만에 랜섬웨어 감염](korea/2026.md#kisa-2026-h2-erp-mssql-ransomware)
- 2026-12-30 [SQL 삽입 사고 8건과 관리자 문자 기능 악용](korea/2026.md#kisa-2026-h2-sqli-sms-abuse)
- 2026-12-30 [부동산 매물 플랫폼의 계약서 내용 유출](korea/2026.md#moomoon-inc-2024-contract-db)
- 2026-12-28 [매트릭스클라우드 콜센터 솔루션 해킹](korea/2026.md#matrixcloud-2026-callback)
- 2026-12-21 [온라인 강의 사이트의 게시판 검색 기능으로 회원 7천여 명 정보 유출](korea/2026.md#najuda-2026-board-search)
- 2026-12-09 [SOOP 온라인몰의 제휴사 관리 기능으로 회원정보 유출](korea/2026.md#soop-2026-store-sqli)
- 2026-10-29 [영훈의료재단(대전선병원·유성선병원) 홈페이지 유출 제재](korea/2026.md#younghoon-hospital-2024-sqli)
- 2026-05-14 [보람상조 고객정보 유출 제재](korea/2026.md#boram-2024-sqli)
- 2026-01-29 [구형 쇼핑몰 솔루션 e나무 SQL 인젝션](korea/2026.md#nhn-commerce-2024-enamu-sqli)
- 2025-11-27 [넷마블 PC 게임 포털 개인정보 유출](korea/2025.md#netmarble-2025-pc-portal)
- 2025-11-21 [이젠·더존하우징·레저플러스 SQL 인젝션 제재](korea/2025.md#ezen-duzonhousing-leisureplus-2025-sqli)
- 2025-07-10 [한국토픽교육센터 SQL 삽입](korea/2025.md#topik-center-2024-sqli)
- 2025-07-04 [써클차트 회원 6만 5,964명 유출](korea/2025.md#kmca-circlechart-2025-backup-table)
- 2025-06-12 [디알플러스·온플랫 SQL 삽입](korea/2025.md#drplus-onplat-2025-sqli)
- 2025-06-12 [전북대 학사시스템 32만 명 유출](korea/2025.md#jbnu-2024-password-reset)
- 2025-06 [한국인정지원센터 홈페이지 유출](korea/2025.md#kasc-2023-sqli)
- 2025-03 [블랙야크 쇼핑몰 SQL 삽입 공격](korea/2025.md#blackyak-2025-sqli)
- 2025-02-27 [스마트빌 회원정보 유출](korea/2025.md#businesson-smartbill-sqli)
- 2025-02-27 [가방팝 옛 판매자 시스템 유출](korea/2025.md#nhn2-gabangpop-legacy-db)
- 2024-10-09 [로또 정보 사이트 게시판의 SQL 삽입으로 13만 명 유출](korea/2025.md#lottorich-2023-sqli)
- 2026-11-17 [라쿠텐증권 시험 환경 유출](world/JAPAN.md#rakuten-securities-2026-staging) (일본)
- 2026-10-29 [메일 발송 서비스 "아라라 메시지" 대량 유출](world/JAPAN.md#arara-2026-mail-delivery-sqli) (일본)
- 2026-10-13 [NICT 주의보: 앱을 분석해 서버를 노리는 공격](world/JAPAN.md#nict-2026-app-to-backend-advisory) (일본)
- 2026-09-02 [클라우드 쇼핑몰 시스템과 이를 쓰는 가게 여섯 곳에 대한 지도](world/JAPAN.md#ppc-2026-cloud-cart-sql-injection) (일본)
- 2026-07-30 [Claude 모델이 보안 시험 중 실제 기관에 침입](world/WORLDWIDE.md#anthropic-claude-2026-test-intrusions) (여러 나라)
- 2026-06-10 [지우지 않은 옛 쇼핑몰을 통한 표 구매자 정보 유출](world/JAPAN.md#ppc-2026-forgotten-old-shop) (일본)
- 2026-01-08 [피플 센트럴, 온라인 인사 프로그램의 자료가 삭제됨](world/ASIA_OCEANIA_AFRICA.md#people-central-2026-hr-saas) (싱가포르)
- 2025-08 [스웨덴 인사관리 소프트웨어 업체 Miljödata 침해](world/EUROPE.md#miljodata-2025-hr-supplier) (스웨덴)

</details>

### <a id="p03"></a>P03 다른 곳에서 유출된 비밀번호로 로그인 시도

다른 사이트에서 유출된 아이디와 비밀번호를 프로그램으로 계속 넣어 본다. 비밀번호를 돌려쓴 회원의 계정이 열린다.

**먼저 할 일**

- 한 주소에서 여러 계정을 시도하는 것과, 여러 주소에서 한 계정을 시도하는 것을 따로 센다.
- 처음 보는 기기에서 로그인하면 추가 확인을 받는다.
- 가입하거나 비밀번호를 바꿀 때 이미 유출된 비밀번호를 거절한다.
- 로그인한 뒤에도 개인정보 화면을 열 때는 한 번 더 확인한다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제5조 제6항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 로그인을 일정 횟수 이상 틀리면 접근을 제한하는 등의 조치를 해야 한다.

**이 저장소의 대비책: 있음**

- [`loginGuard.js`](../reference/backend-node/loginGuard.js) `createLoginGuard`: 계정별·주소별·전체 실패를 함께 세어 막거나 추가 확인을 요구한다
- [`loginGuard.js`](../reference/backend-node/loginGuard.js) `createDeviceMarks`: 전에 쓰던 기기인지 알아본다
- [`loginGuard.js`](../reference/backend-node/loginGuard.js) `breachedPasswordCount`: 유출된 비밀번호인지 확인한다
- 모자란 점: 횟수를 서버 한 대의 메모리에서 센다. 서버가 여러 대면 공용 저장소를 붙여야 한다.
- **Opus 5.6도 모르는 것:** 수천 개 주소에서 한 번씩만 천천히 시도하는 공격을 정상 로그인과 확실히 구분하는 방법.

<details><summary>관련 사고: 한국 6건, 해외 6건</summary>

- [개인정보보호위원회 결정 2건](KOREA_DECISIONS_2025_2026.md#p03)
- 2025-12 [G마켓 간편결제 무단 결제](korea/2025.md#gmarket-2025-smilepay-fraud)
- 2025-04-10 [기프티쇼 계정 대입 공격, 정보 가림으로 피해를 줄인 사례](korea/2025.md#giftishow-2023-credential-stuffing)
- 2025-04 [티머니 카드&페이 계정 대입 공격](korea/2025.md#tmoney-2025-credential-stuffing)
- 2025-03 [올리브영 온라인몰 계정 대입 공격](korea/2025.md#oliveyoung-2025-credential-stuffing)
- 2025-01 [GS25·GS샵 계정 대입 공격](korea/2025.md#gs-retail-2025-credential-stuffing)
- 2023-11-23 [SK스토아 4,400만 번 로그인 시도와 12만 5천 명 유출](korea/2025.md#skstoa-2023-credential-stuffing)
- 2026-12-21 [바가로, 저장된 비밀번호와 그것을 푸는 열쇠가 함께 유출](world/AMERICAS.md#vagaro-2026-password-key) (미국)
- 2026-12-16 [보건위원회, 추가 인증 없는 원격접속과 다섯 글자 비밀번호](world/UK_IRELAND.md#nhs-dumfries-galloway-2024-ico-fine) (영국)
- 2026-11-16 [미쓰모아: 다른 곳에서 얻은 비밀번호로 들어와 일정 기능 결함까지](world/JAPAN.md#meetsmore-2026-stuffing-then-schedule-flaw) (일본)
- 2026-10 [이탈리아 엔지니어링 회사 랜섬웨어와 과징금](world/EUROPE.md#nier-ingegneria-2024-ransomware-fine) (이탈리아)
- 2025-04-04 [호주 퇴직연금, 훔친 비밀번호로 로그인](world/ASIA_OCEANIA_AFRICA.md#australian-super-funds-2025-credential-stuffing) (호주)
- 2025-04-03 [증권 계좌 탈취와 무단 주식 거래](world/JAPAN.md#japan-brokerages-2025-account-takeover) (일본)

</details>

### <a id="p04"></a>P04 관리자 화면과 업무 계정이 뚫림

관리자 화면이 인터넷에 열려 있고 비밀번호 하나로 들어갈 수 있다. 계정 하나가 뚫리면 고객 정보 전체가 나간다.

**먼저 할 일**

- 관리자 화면은 회사나 VPN 주소에서만 열리게 한다.
- 모든 관리자 계정에 2단계 인증을 켠다. 함께 쓰는 계정은 사람별로 나눈다.
- 쓰지 않는 관리자 계정은 오늘 지우고, 모르는 계정이 늘지 않았는지 달마다 본다.
- 새 관리자 계정이 생기거나 회원 명단을 내려받으면 대표의 휴대전화로 바로 알림이 오게 한다.
- 회사 밖에서 관리자 화면이 열리는지 점검 도구로 확인한다.
- 비밀번호를 여러 번 틀리면 잠시 막는다.
- 단체 문자 발송과 회원 명단 내려받기는 로그인해 있어도 한 번 더 확인하고 하루 한도를 둔다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제6조 제1항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 개인정보 시스템에 접속할 수 있는 주소(IP) 등을 제한해야 한다.
- [안전성 확보조치 기준 제6조 제2항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 직원이 밖에서 개인정보 시스템에 접속하려면 인증서, 보안토큰, 일회용 비밀번호 같은 안전한 인증수단을 써야 한다. 이용자가 아닌 사람의 정보만 있는 시스템은 VPN 같은 안전한 접속수단으로 대신할 수 있다.

**이 저장소의 대비책: 있음**

- [`adminGate.js`](../reference/backend-node/adminGate.js) `createNetworkAllowList`: 정한 주소에서만 관리자 화면을 연다
- [`adminGate.js`](../reference/backend-node/adminGate.js) `createSecondFactor`: 6자리 숫자로 2단계 인증을 한다
- [`loginGuard.js`](../reference/backend-node/loginGuard.js) `createLoginGuard`: 반복해서 틀리는 로그인을 막는다
- [`outside_check.py`](../reference/ops-python/outside_check.py) `def check_page`: 밖에서 관리자 화면이 열리는지 본다
- [`twoPersonApproval.js`](../reference/backend-node/twoPersonApproval.js) `createApprovalDesk`: 단체 문자나 명단 내려받기를 다른 사람이 승인해야 실행되게 한다
- [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) `def _account_rules`: 계정 목록에서 오래 쓰지 않은 계정, 함께 쓰는 계정, 2단계 인증이 꺼진 계정을 알려 준다
- 모자란 점: 6자리 숫자는 가짜 로그인 화면으로 가로챌 수 있다. 가로챌 수 없는 패스키 코드는 이 저장소에 아직 없다. 새 관리자 계정이 생긴 것을 스스로 알아채는 코드도 없다. 계정 목록을 사람이 보거나 알림을 직접 연결해야 한다.

<details><summary>관련 사고: 한국 51건, 해외 48건</summary>

- [개인정보보호위원회 결정 16건](KOREA_DECISIONS_2025_2026.md#p04)
- 2027-01-02 [대학교재 출판사 홈페이지 관리자 화면 무단 접속](korea/2027.md#green-publisher-2026-plain-passwords)
- 2026-12-31 [KFC코리아 그룹웨어 무단 접속과 급여 문서 유출](korea/2026.md#kfc-korea-2026-groupware)
- 2026-12-31 [안 쓰던 관리자 계정으로 시작된 회원정보 유출](korea/2026.md#seoul-health-support-2026-unused-admin)
- 2026-12-30 [권한을 확인하지 않는 API로 회원정보 대량 조회](korea/2026.md#kisa-2026-h2-api-authorization)
- 2026-12-30 [SQL 삽입 사고 8건과 관리자 문자 기능 악용](korea/2026.md#kisa-2026-h2-sqli-sms-abuse)
- 2026-12-30 [부동산 매물 플랫폼의 계약서 내용 유출](korea/2026.md#moomoon-inc-2024-contract-db)
- 2026-12-28 [의사단체 홈페이지에 외부인이 만든 관리자 계정](korea/2026.md#kma-2026-rogue-admin-account)
- 2026-12-27 [카카오클라우드 관리자 계정 탈취](korea/2026.md#kakao-cloud-2026-admin)
- 2026-12-26 [기프트코인 옛 관리자 계정과 회원 검색 기능 악용](korea/2026.md#giftcoin-2026-old-admin)
- 2026-12-23 [글로우픽 관리자 시스템 침입과 회원 계정 117만 개 유출](korea/2026.md#glowpick-2026-admin-system)
- 2026-12-22 [캐치테이블 매장 관리자 계정으로 고객 명단 유출](korea/2026.md#catchtable-2026-store-account)
- 2026-12-21 [병원 결제 위탁사 SmartRPA 무단 접근](korea/2026.md#hospital-payment-2026-smartrpa)
- 2026-12-18 [소프트웨어 회사의 기술지원 게시판과 홈페이지 문의 내역 유출](korea/2026.md#inswave-2026-inquiry-board)
- 2026-12-17 [팬박스 상품 검색 취약점으로 회원·주문 정보 유출](korea/2026.md#fanbox-kr-2026-admin-password)
- 2026-12-17 [마이풀 위조 로그인 정보로 회원 조회, 71일 뒤 확인](korea/2026.md#mypool-2026-forged-login)
- 2026-12-16 [겟스마트, 외부 관리 서비스에서 유출된 클라우드 키로 회원정보 유출](korea/2026.md#getsmart-2026-leaked-cloud-key)
- 2026-12-11 [보험대리점 영업지원시스템 '웹곰스' 무단 접속](korea/2026.md#global-financial-sales-2026-webgoms)
- 2026-12-10 [아이스크림미디어 45만 건 유출](korea/2026.md#icecream-media-2025-admin-page)
- 2026-12-04 [세계일보 10년 치 입사지원서 유출](korea/2026.md#segye-2026-job-applicants)
- 2026-12-01 [소개팅 앱 관리자 기능의 결함으로 사진·채팅과 비회원 연락처까지 유출](korea/2026.md#amanda-2026-admin-function)
- 2026-12 [캐시워크 관리자 계정 무차별 로그인](korea/2026.md#cashwalk-2026-admin-bruteforce)
- 2026-12 [옵스나우 클라우드 연동정보 유출](korea/2026.md#opsnow-2026-cloud-integration)
- 2026-11-29 [망고페이 청구·결제 내역이 2주 사이 세 번 유출](korea/2026.md#mangopay-2026-password-reset)
- 2026-11-25 [토큰포스트 관리자 계정 탈취와 화면 스크립트 변조](korea/2026.md#tokenpost-2026-admin-script)
- 2026-11-04 [공공배달앱 점주 계좌번호와 직원 접속정보 유출](korea/2026.md#daeguro-2026-store-accounts)
- 2026-11 [중소 금융업체 자금 탈취(이나인페이·줌펀드·페이허브 등)](korea/2026.md#inainpay-zoomfund-2026-theft)
- 2026-11 [대학 연구관리시스템(rERP) 등 연쇄 해킹](korea/2026.md#universities-2026-rerp)
- 2026-10-22 [출판사 채용 메일함 도용 추정과 지원자에게 온 가짜 문자](korea/2026.md#catholic-publisher-2024-hr-mailbox)
- 2026-10-06 [대형 교회 두 곳의 업무 시스템 침해와 교인 정보 유출 정황](korea/2026.md#two-churches-2026-linked-systems)
- 2026-09-14 [공인중개사협회 사이버교육원 회원정보 유출](korea/2026.md#kar-realtor-2024-shared-admin)
- 2026-08-21 [KISA 2026년 상반기 가상화 서버 공격 보고서](korea/2026.md#kisa-2026-h1-virtualization)
- 2026-07-09 [락앤락 회원 130만 명 유출](korea/2026.md#locknlock-2024-mailserver)
- 2026-07-09 [썬포토 쇼핑몰 회원 17만 명 유출](korea/2026.md#sunphoto-2024-admin-page)
- 2026-07-09 [유베이스 홈페이지 관리자 페이지 침입](korea/2026.md#ubase-2024-admin-page)
- 2026-07-06 [퇴사자가 남아 있던 관리자 계정으로 회원 명단 내려받음](korea/2026.md#maengho-2024-former-employee)
- 2026-04-23 [듀오 회원 DB 유출](korea/2026.md#duo-2025-member-db)
- 2026-03 [현대엘리베이터 거래처 임직원 정보 유출](korea/2026.md#hyundai-elevator-2026-account)
- 2025-11-21 [법무법인 로고스 소송자료 유출](korea/2025.md#logos-lawfirm-2024-documents)
- 2025-10-23 [한양CC·서울CC 회원정보 유출](korea/2025.md#hanyang-seoul-cc-2025-shared-account)
- 2025-06-12 [디알플러스·온플랫 SQL 삽입](korea/2025.md#drplus-onplat-2025-sqli)
- 2025-06 [한국인정지원센터 홈페이지 유출](korea/2025.md#kasc-2023-sqli)
- 2025-04 [보험대리점 전산업체를 통한 해킹](korea/2025.md#ga-genexon-2025-vendor)
- 2025-04 [KS한국고용정보 인사 서류 유출](korea/2025.md#ks-employment-info-2025-hr-system)
- 2025-03 [블랙야크 쇼핑몰 SQL 삽입 공격](korea/2025.md#blackyak-2025-sqli)
- 2025-02-27 [스마트빌 회원정보 유출](korea/2025.md#businesson-smartbill-sqli)
- 2024-12-01 [전남테크노파크 DB 삭제·협박](korea/2025.md#jeonnam-technopark-db-wipe)
- 2024-08-23 [자격시험 사이트의 글쓰기 도구로 올라온 웹셸, 경찰 연락으로 유출 확인](korea/2025.md#atc-center-2023-editor-webshell)
- 2024-07-15 [클래스유 160만 명 유출, 직원들이 함께 쓴 DB 관리자 계정](korea/2025.md#classu-2023-db-admin-account)
- 2024-07-12 [부산국제금융진흥원, 5일쯤 인터넷에 열린 업무시스템에 랜섬웨어](korea/2025.md#bifc-2024-five-day-ransomware)
- 2024-02 [국립항공박물관, 함께 쓰던 관리자 계정으로 회원정보 유출과 사칭 문자](korea/2025.md#aviation-museum-2024-shared-admin)
- 2024-01-02 [보험금 청구 사이트의 DB가 인터넷에 열려 자료 삭제와 비트코인 요구](korea/2025.md#cis-insurance-2023-open-db)
- 2026-12-31 [자피어 자동화 단계에 직접 적은 키를 외부인이 볼 수 있었던 사고](world/WORLDWIDE.md#zapier-2026-looker-zap-secrets) (여러 나라)
- 2026-12-23 [머니그램, 전산 상담 창구가 사칭범에게 로그인을 초기화해 줘 제재금](world/AMERICAS.md#moneygram-2026-helpdesk-reset) (미국)
- 2026-12-16 [보건위원회, 추가 인증 없는 원격접속과 다섯 글자 비밀번호](world/UK_IRELAND.md#nhs-dumfries-galloway-2024-ico-fine) (영국)
- 2026-12-11 [행사 운영 서비스 eventos 관리 화면 침입](world/JAPAN.md#bravesoft-eventos-2026-admin-keys) (일본)
- 2026-12-11 [뉴욕주와 회계법인 삭스, 통지까지 16개월](world/AMERICAS.md#sax-2026-nyag-settlement) (미국)
- 2026-12-10 [랜섬웨어 피해를 본 폴란드 검사기관 ALAB 과징금](world/EUROPE.md#alab-laboratoria-2026-uodo-fine) (폴란드)
- 2026-12-04 [쇼프라이트, 여러 직원이 같이 쓰면서 한 번도 바꾸지 않은 비밀번호](world/ASIA_OCEANIA_AFRICA.md#shoprite-2026-shared-password-order) (남아프리카공화국)
- 2026-11-25 [숫자 네 자리 관리자 비밀번호가 뚫린 렌터카 관리 시스템](world/JAPAN.md#ppc-2026-rental-car-four-digit-password) (일본)
- 2026-11-25 [라자앤탄 법률사무소, 사흘 동안의 경고를 정상 작업으로 오해](world/ASIA_OCEANIA_AFRICA.md#rajah-tann-2026-ignored-alerts) (싱가포르)
- 2026-10-21 [오나마에닷컴 데스크톱 클라우드 침입과 서비스 종료](world/JAPAN.md#gmo-internet-2026-desktop-cloud) (일본)
- 2026-10-21 [법원: 가짜 계좌 안내에 속아 보낸 쪽이 다시 내야 한다](world/ASIA_OCEANIA_AFRICA.md#pandora-franchisee-2026-who-pays-twice) (호주)
- 2026-10-20 [2012년에 만든 시험 계정, 비밀번호는 Password1](world/UK_IRELAND.md#ogi-data-cymru-2024-test-account) (영국)
- 2026-10-16 [소아 진료 네트워크와 전산 관리업체가 함께 제재](world/AMERICAS.md#bchp-xtium-2026-it-provider) (미국)
- 2026-10-06 [진짜 에이소스 앱에 뜬 협박 메시지](world/UK_IRELAND.md#asos-2026-push-notification) (영국)
- 2026-10-06 [광고 대행사 솔티독의 구글 광고 관리 계정 탈취](world/JAPAN.md#saltydog-2026-google-ads-manager) (일본)
- 2026-10-05 [스칼라커뮤니케이션즈의 두 차례 침해와 손보재팬](world/JAPAN.md#scala-2026-i-ask-i-entry) (일본)
- 2026-08-28 [중고 의류점 카인드오르: 가짜 메일로 쇼핑몰 관리 계정 도난](world/JAPAN.md#kindal-2026-shop-staff-account-phishing) (일본)
- 2026-07-16 [통신사 대리점을 속인 가짜 기술지원 직원](world/EUROPE.md#wind-tre-2026-shop-impersonation) (이탈리아)
- 2026-06-02 [울트라휴먼, 감염된 노트북에서 훔친 로그인 정보](world/ASIA_OCEANIA_AFRICA.md#ultrahuman-2026-infected-laptop) (인도)
- 2026-05-01 [캔버스, 공격자가 무료 교사 계정을 이용했다](world/AMERICAS.md#instructure-canvas-2026-free-accounts) (미국)
- 2026-04-30 [영국 정부 2025/26 조사, 작은 회사를 향한 공격](world/UK_IRELAND.md#uk-breaches-survey-2026-small-firms) (영국)
- 2026-04-03 [YCC정보시스템, 지방자치단체 위탁업체 랜섬웨어 공격](world/JAPAN.md#ycc-information-system-2026-municipal-vendor) (일본)
- 2026-03-14 [네덜란드 에퍼시의 가짜 화면 속임수와 자료 절도](world/EUROPE.md#epe-2026-clickfix) (네덜란드)
- 2026-02-19 [작은 치료 기관, 메일 계정 하나가 뚫려 10만 3천 달러 합의](world/AMERICAS.md#top-of-the-world-2026-hipaa) (미국)
- 2026-02-12 [2026년 4월부터 사이버 에센셜, 추가 인증 없는 클라우드 로그인은 탈락](world/UK_IRELAND.md#cyber-essentials-2026-mfa-rule) (영국)
- 2026-01-29 [프랑스 공공 고용센터 프랑스 트라바유 과징금](world/EUROPE.md#france-travail-2026-cnil-fine) (프랑스)
- 2025-12-23 [손님을 속이는 데 쓰인 호텔 계정 탈취](world/WORLDWIDE.md#hotels-2025-hijacked-booking-accounts) (여러 나라)
- 2025-12-22 [제때 막은 사기 송금](world/ASIA_OCEANIA_AFRICA.md#senegal-oil-company-2025-stopped-transfer) (세네갈)
- 2025-11-04 [니혼게이자이신문 슬랙 무단 로그인](world/JAPAN.md#nikkei-2025-slack) (일본)
- 2025-10-19 [아스쿨 랜섬웨어 피해](world/JAPAN.md#askul-2025-ransomware) (일본)
- 2025-10-15 [외주 업체 캐피타, 58시간 동안 답이 없던 보안 경고](world/UK_IRELAND.md#capita-2023-ico-fine) (영국)
- 2025-10-14 [자동차보험사 8곳, 친절한 자동 입력 기능이 면허번호를 내줬다](world/AMERICAS.md#ny-car-insurers-2025-prefill) (미국)
- 2025-10-09 [직원 포털을 통해 빼돌린 급여](world/AMERICAS.md#us-universities-2025-payroll-redirect) (미국)
- 2025-10-04 [미노공업, 임시 VPN 계정으로 침입](world/JAPAN.md#mino-kogyo-2025-temporary-vpn-account) (일본)
- 2025-09-29 [아사히그룹 랜섬웨어 피해](world/JAPAN.md#asahi-group-2025-ransomware) (일본)
- 2025-09-25 [어린이집 원아 8,000명 정보로 협박](world/UK_IRELAND.md#kido-nurseries-2025-children-data) (영국)
- 2025-08-27 [앤트로픽, 범죄자 한 명이 Claude Code로 17곳 이상을 협박했다고 발표](world/WORLDWIDE.md#anthropic-2025-ai-run-extortion) (여러 나라)
- 2025-08-21 [아다스트리아와 마이 주얼리, 2단계 인증 없는 관리자 계정](world/ASIA_OCEANIA_AFRICA.md#adastria-kwongs-hk-2025-retailers) (홍콩)
- 2025-08 [네덜란드 검진 검사기관의 환자 정보 절도](world/EUROPE.md#clinical-diagnostics-2025-lab) (네덜란드)
- 2025-07-29 [세인트폴시, 공격을 막으려고 스스로 전산망을 껐다](world/AMERICAS.md#st-paul-2025-ransomware) (미국)
- 2025-07 [이지네틱, 쉽게 맞힐 수 있는 데이터베이스 관리자 비밀번호](world/ASIA_OCEANIA_AFRICA.md#ezynetic-2025-weak-sa-password) (싱가포르)
- 2025-06-13 [웨스트젯, 직원 사칭으로 2단계 인증을 통과](world/AMERICAS.md#westjet-2025-employee-impersonation) (캐나다)
- 2025-04-16 [작은 법률사무소, 쓰지 않는 프로그램에 남은 잊힌 관리자 계정](world/UK_IRELAND.md#dpp-law-2022-old-admin-account) (영국)
- 2025-04 [코옵, 랜섬웨어는 막았지만 조합원 정보 유출](world/UK_IRELAND.md#coop-uk-2025-account-reset) (영국)
- 2025-02-11 [매카이 기념병원, 응급실 컴퓨터가 랜섬웨어에 잠김](world/ASIA_OCEANIA_AFRICA.md#mackay-memorial-hospital-2025-crazyhunter) (대만)
- 2025-01 [미국 FTC, 고대디가 호스팅 보안 약속을 지키지 않았다고 지적](world/AMERICAS.md#godaddy-2025-ftc-order) (미국)
- 2025-01 [파워스쿨, 협력 직원의 로그인 하나로 수많은 학교 기록이 열렸다](world/AMERICAS.md#powerschool-2024-support-portal) (미국)
- 2023-09-25 [랜섬웨어 공격 뒤 문을 닫은 운송회사 KNP](world/UK_IRELAND.md#knp-logistics-2023-closure) (영국)

</details>

### <a id="p05"></a>P05 원격접속과 VPN

재택근무나 유지보수를 위해 열어 둔 VPN, 원격 데스크톱, SSH로 들어온다. 비밀번호만 쓰거나 장비의 보안 업데이트를 미룬 곳이 당한다.

**먼저 할 일**

- 원격 데스크톱과 SSH를 인터넷 전체에 열어 두지 않는다.
- VPN에 2단계 인증을 켜고 장비 제조사의 보안 공지를 달마다 확인한다.
- 쓰지 않는 VPN 계정과 업체 계정을 지운다.
- SSH는 비밀번호 로그인을 끄고 키로만 들어간다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제6조 제2항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 직원이 밖에서 개인정보 시스템에 접속하려면 인증서, 보안토큰, 일회용 비밀번호 같은 안전한 인증수단을 써야 한다. 이용자가 아닌 사람의 정보만 있는 시스템은 VPN 같은 안전한 접속수단으로 대신할 수 있다.

**이 저장소의 대비책: 일부**

- [`sshd-hardened.conf`](../templates/remote-access/sshd-hardened.conf) `PasswordAuthentication no`: SSH 서버 설정 예시
- [`remote-access/README.md`](../templates/remote-access/README.md) `## 3. VPN과 방화벽 장비`: VPN 장비에서 볼 것과 업데이트하는 방법
- [`outside_check.py`](../reference/ops-python/outside_check.py) `def check_port`: 밖에서 원격접속 문이 열려 있는지 본다
- [`remote-access/README.md`](../templates/remote-access/README.md) `## 1. 무엇을 열고 무엇을 닫을까요`: 원격접속 가운데 열어 둘 것과 닫을 것을 정하는 표
- [`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md) `## 2. NAS: 직접 할 수 있는 점검`: 저장장치(NAS)를 밖에서 여는 기능을 끄고 확인하는 순서
- 모자란 점: VPN 장비의 설정과 업데이트 방법은 제품마다 달라 코드로 담지 못했다.

<details><summary>관련 사고: 한국 8건, 해외 23건</summary>

- [개인정보보호위원회 결정 2건](KOREA_DECISIONS_2025_2026.md)
- 2026-12-09 [KISA 침해사고 급증 기업 점검 권고](korea/2026.md#kisa-2026-credential-api-advisory)
- 2026-12-08 [병·의원 대상 나이트스파이어 랜섬웨어](korea/2026.md#small-clinics-2026-nightspire)
- 2026-12-03 [에어스메디컬 원격지원 경로로 고객지원 메일·파일 유출](korea/2026.md#airsmed-2026-remote-support)
- 2026-10-18 [더존비즈온 내부 시스템·백업서버 침해](korea/2026.md#douzone-bizon-2026-vpn-backup)
- 2025-10-17 [정부 온나라시스템 무단 접속과 행정 인증서 유출](korea/2025.md#government-onnara-2025-gpki)
- 2025-07-24 [해성디에스 SSL-VPN 미패치 유출 처분](korea/2025.md#haesung-ds-2023-sslvpn)
- 2025-07-14 [SGI서울보증 랜섬웨어](korea/2025.md#sgi-seoul-guarantee-2025-ransomware)
- 2023-12-29 [인천시 소식지 구독자 정보 유출, 방화벽이 멈춘 5시간과 비밀번호 없는 원격접속](korea/2025.md#incheon-city-2023-newsletter-db)
- 2026-12-28 [예일 뉴헤이븐 헬스, 일시적으로 꺼 둔 2단계 인증](world/AMERICAS.md#yale-new-haven-health-2026-settlement) (미국)
- 2026-12-16 [보건위원회, 추가 인증 없는 원격접속과 다섯 글자 비밀번호](world/UK_IRELAND.md#nhs-dumfries-galloway-2024-ico-fine) (영국)
- 2026-11-25 [스키장 출입 게이트 시스템 랜섬웨어 감염](world/JAPAN.md#ppc-2026-ski-gate-open-rdp) (일본)
- 2026-11-18 [오사키전기공업 랜섬웨어 피해](world/JAPAN.md#osaki-electric-2026-vpn-ransomware) (일본)
- 2026-11-11 [스크린커넥트, 빈 키를 받아들인 추가 기능이 의심되는 공격](world/WORLDWIDE.md#screenconnect-2026-addon-blank-key) (여러 나라)
- 2026-11-09 [보안이 부족한 프랑스 지방 공공기관에 과징금 10건](world/EUROPE.md#french-local-authorities-2026-cnil-fines) (프랑스)
- 2026-10 [이탈리아 엔지니어링 회사 랜섬웨어와 과징금](world/EUROPE.md#nier-ingegneria-2024-ransomware-fine) (이탈리아)
- 2026-09-02 [남아 있던 시험용 VPN 계정으로 침입](world/JAPAN.md#ppc-2026-leftover-test-vpn-account) (일본)
- 2026-08-31 [은행 돈을 훔친 혐의를 받는 전 IT 인턴](world/ASIA_OCEANIA_AFRICA.md#cabs-2026-former-intern) (짐바브웨)
- 2026-04-23 [야우얏췬 가든시티 클럽, 낡은 원격 접속 프로그램이 입구가 됨](world/ASIA_OCEANIA_AFRICA.md#yau-yat-chuen-club-2026-remote-tool) (홍콩)
- 2026-02-13 [일본의과대학 무사시코스기병원 간호사 호출 서버 공격](world/JAPAN.md#nms-musashikosugi-hospital-2026-nursecall) (일본)
- 2026-01-30 [폴란드 풍력·태양광 발전소와 열병합발전소 파괴 공격](world/EUROPE.md#poland-energy-2025-vpn-default-passwords) (폴란드)
- 2026-01-14 [2024년 유출 사고로 Free와 Free Mobile에 과징금](world/EUROPE.md#free-2026-cnil-fine) (프랑스)
- 2026-01-08 [에어 시노유로 여행사, 낡은 서버와 책임자 부재, 사라진 접속 기록](world/ASIA_OCEANIA_AFRICA.md#air-sino-euro-2026-travel-agency) (싱가포르)
- 2026-01-08 [피플 센트럴, 온라인 인사 프로그램의 자료가 삭제됨](world/ASIA_OCEANIA_AFRICA.md#people-central-2026-hr-saas) (싱가포르)
- 2025-12 [마퀴스, 소프트웨어 업체 한 곳에서 은행 74곳 이상의 고객 정보 유출](world/AMERICAS.md#marquis-2025-firewall-vendor) (미국)
- 2025-10-04 [미노공업, 임시 VPN 계정으로 침입](world/JAPAN.md#mino-kogyo-2025-temporary-vpn-account) (일본)
- 2025-09-29 [아사히그룹 랜섬웨어 피해](world/JAPAN.md#asahi-group-2025-ransomware) (일본)
- 2025-09-17 [소닉월 클라우드 백업을 쓴 모든 고객의 방화벽 설정 파일 유출](world/WORLDWIDE.md#sonicwall-2025-cloud-backup) (여러 나라)
- 2025-03-27 [추가 인증 없는 계정 하나로 과징금을 낸 의료 소프트웨어 회사](world/UK_IRELAND.md#advanced-software-2022-ico-fine) (영국)
- 2025-03-19 [이세토에 대한 일본 개인정보보호위원회의 지도](world/JAPAN.md#ppc-iseto-2025-guidance) (일본)
- 2025-02-13 [오카야마현 정신과의료센터 랜섬웨어 피해와 조사 보고서](world/JAPAN.md#okayama-psychiatric-center-2024-ransomware) (일본)
- 2025-01 [파워스쿨, 협력 직원의 로그인 하나로 수많은 학교 기록이 열렸다](world/AMERICAS.md#powerschool-2024-support-portal) (미국)

</details>

### <a id="p06"></a>P06 접속키와 토큰 유출

클라우드 접속키, 깃허브 토큰, API 키가 소스코드, 개발자 PC, 협력업체에서 빠져나간다. 공격자는 뚫을 필요 없이 정상 접속한다.

**먼저 할 일**

- 점검 도구로 소스코드와 깃 기록에 적힌 키를 찾는다.
- 찾은 키는 지우는 것으로 끝내지 않고 폐기한 뒤 새로 발급한다. 지워도 깃 기록에는 남는다.
- 오래 쓰는 키 대신 자동으로 만료되는 임시 키를 쓴다. 안 되면 접속 주소와 권한을 좁힌다.
- 키마다 담당자와 만든 날을 목록에 적고, 퇴사나 계약 종료 때 바꾼다.

**이 저장소의 대비책: 있음**

- [`secret_scan.py`](../reference/ops-python/secret_scan.py) `def scan_history`: 코드와 깃 기록에서 키를 찾는다
- [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) `def _secret_rules`: 바꿀 때가 지났거나 만료된 키, 코드나 메신저에 둔 키를 알려 준다
- [`inventory.example.json`](../templates/sme-ops/inventory.example.json) `last_rotated`: 키 목록 예시
- [`logMask.js`](../reference/backend-node/logMask.js) `maskText`: 기록에 키와 비밀번호가 남지 않게 가린다
- [`APP_BEFORE_RELEASE.md`](../templates/sme-ops/APP_BEFORE_RELEASE.md) `## 3. 누구나 내려받는 파일에 든 키`: 손님이 내려받는 화면 파일에 비밀 키가 들어 있는지 찾는 법. 브라우저에 두어도 되는 키와 안 되는 키의 구별은 2장에 있다
- 모자란 점: 새어 나간 키가 이미 쓰였는지는 클라우드의 접속 기록을 사람이 봐야 안다. 자동으로 확인하는 코드는 없다.

<details><summary>관련 사고: 한국 24건, 해외 36건</summary>

- 2027-01-01 [헬스앤유 접근 키 도용과 건강기록 유출](korea/2027.md#sevenelec-2026-access-key)
- 2026-12-31 [서울대 구글 메일 유지보수 업체 해킹](korea/2026.md#snu-2026-mail-vendor)
- 2026-12-29 [네오위즈 피망 클라우드 저장소 유출](korea/2026.md#neowiz-2026-cloud-key)
- 2026-12-28 [도용된 제미나이 API 키로 하루 2,212만 원 청구](korea/2026.md#gemini-api-key-2026-stolen-bill)
- 2026-12-27 [카카오클라우드 관리자 계정 탈취](korea/2026.md#kakao-cloud-2026-admin)
- 2026-12-27 [토스 임직원 정보 유출(외부 보안업체 경유)](korea/2026.md#toss-2026-security-vendor)
- 2026-12-25 [네이버클라우드 공공기관용 서비스 침해와 고객사 마인드로직의 키 교체](korea/2026.md#naver-cloud-2026-nks-mindlogic)
- 2026-12-21 [스마트카라 수리 접수 시스템에서 고객정보 유출](korea/2026.md#smartkara-2026-repair-requests)
- 2026-12-16 [겟스마트, 외부 관리 서비스에서 유출된 클라우드 키로 회원정보 유출](korea/2026.md#getsmart-2026-leaked-cloud-key)
- 2026-12-09 [KISA 침해사고 급증 기업 점검 권고](korea/2026.md#kisa-2026-credential-api-advisory)
- 2026-12-04 [효성에프엠에스 연동정보 노출과 메뉴잇 고객 유출](korea/2026.md#hyosung-fms-2026-menuit)
- 2026-12-03 [솔트웨어 핏클라우드 고객사 AWS 무단 접근](korea/2026.md#saltware-fitcloud-2026-aws-keys)
- 2026-12-02 [NC 다이노스 홈페이지 회원정보 유출](korea/2026.md#ncdinos-2026-access-key)
- 2026-12 [옵스나우 클라우드 연동정보 유출](korea/2026.md#opsnow-2026-cloud-integration)
- 2026-12 [웅진씽크빅 학습정보·인사정보 유출](korea/2026.md#woongjin-thinkbig-2026-api)
- 2026-10-06 [대형 교회 두 곳의 업무 시스템 침해와 교인 정보 유출 정황](korea/2026.md#two-churches-2026-linked-systems)
- 2026-09-28 [한국은행 연수 위탁업체 깃허브 침해](korea/2026.md#bok-vendor-2026-github)
- 2026-07-14 [GitHub 개인 액세스 토큰 대량 유출](korea/2026.md#police-2026-github-pat-leak)
- 2026-06-11 [데이원컴퍼니(패스트캠퍼스·콜로소) 정보 유출](korea/2026.md#day1company-2026-github-key)
- 2026-06 [티빙 접속키 탈취와 계정정보 유출](korea/2026.md#tving-2026-access-key)
- 2026-05-20 [Trivy·TanStack 등 개발도구 연쇄 공급망 공격](korea/2026.md#kisa-2026-trivy-tanstack-supply-chain)
- 2026-02-13 [강남경찰서 보관 비트코인 유출](korea/2026.md#gangnam-police-2026-btc-loss)
- 2025-03-04 [위믹스 플레이 브릿지 볼트 탈취](korea/2025.md#wemix-2025-bridge-vault)
- 2024-07-15 [클래스유 160만 명 유출, 직원들이 함께 쓴 DB 관리자 계정](korea/2025.md#classu-2023-db-admin-account)
- 2026-12-31 [자피어 자동화 단계에 직접 적은 키를 외부인이 볼 수 있었던 사고](world/WORLDWIDE.md#zapier-2026-looker-zap-secrets) (여러 나라)
- 2026-12-24 [NHG 헬스, 설문 서비스와 연결된 약점이 의심되는 고객 관리 시스템 무단 접근](world/ASIA_OCEANIA_AFRICA.md#nhg-health-2026-survey-service) (싱가포르)
- 2026-12-16 [종료한 AI 서비스 "옛 차프로"의 API 키 유출](world/JAPAN.md#expert-chapro-2026-closed-service-api-keys) (일본)
- 2026-12-15 [기타센터, 잊힌 접속키와 옛 서버로 11년 치 주문 정보 유출](world/AMERICAS.md#guitar-center-2026-legacy-proxy) (미국)
- 2026-12-11 [행사 운영 서비스 eventos 관리 화면 침입](world/JAPAN.md#bravesoft-eventos-2026-admin-keys) (일본)
- 2026-12-07 [NHN테코러스 메일 발송 서비스 침입과 라이브포켓 약 1,040만 건](world/JAPAN.md#nhn-techorus-mmds-2026-mail-delivery) (일본)
- 2026-11-27 [로리팝 서버 분석 시스템 유출](world/JAPAN.md#gmo-pepabo-lolipop-2026-analytics) (일본)
- 2026-11-27 [ZOZO 개발 환경 무단 접속](world/JAPAN.md#zozo-2026-dev-environment) (일본)
- 2026-11-26 [이지DNS, 고객이 맡긴 클라우드 키로 AI 서비스를 쓴 사고](world/AMERICAS.md#easydns-2026-stored-cloud-keys) (캐나다)
- 2026-11-25 [가짜 채용 면접에서 시작된 원패스워드 고객 기록 유출](world/WORLDWIDE.md#1password-2026-fake-interview) (여러 나라)
- 2026-11-24 [페이나우 전자영수증, 입구 하나를 막고 아흐레 뒤 또 하나를 발견](world/ASIA_OCEANIA_AFRICA.md#paynow-einvoice-2026-second-path) (대만)
- 2026-11-20 [메루카리: AI 기능 위탁업체에서 유출됐을 가능성](world/JAPAN.md#mercari-2026-notion-ai-subprocessor) (일본)
- 2026-11-18 [키푸 가맹점 접속 키 노출 가능성](world/AMERICAS.md#khipu-2026-merchant-api-keys) (칠레)
- 2026-11-12 [주문 관리 서비스 고쿠시스템 주문 자료 유출](world/JAPAN.md#goqsystem-2026-order-management) (일본)
- 2026-11 [사이버비즈, 분석 서비스 접속키가 새어 여러 쇼핑몰 주문이 영향을 받음](world/ASIA_OCEANIA_AFRICA.md#cyberbiz-2026-analytics-key) (대만)
- 2026-10-29 [메일 발송 서비스 "아라라 메시지" 대량 유출](world/JAPAN.md#arara-2026-mail-delivery-sqli) (일본)
- 2026-10-29 [바이낸스 출금 시스템을 통한 도난](world/WORLDWIDE.md#binance-2026-withdrawal-system) (여러 나라)
- 2026-10-21 [레일웨이, 고객의 AI 키를 골라 훔친 공격](world/WORLDWIDE.md#railway-2026-stolen-ai-keys) (여러 나라)
- 2026-10-16 [홈페이지 제작 서비스 스튜디오의 클라우드 침입](world/JAPAN.md#studio-2026-site-builder-cloud-credentials) (일본)
- 2026-10-15 [인도 CERT-In, AI 에이전트가 방치된 접속키를 썼지만 아무도 몰랐다](world/ASIA_OCEANIA_AFRICA.md#cert-in-2026-ai-agents-advisory) (인도)
- 2026-08-04 [정상 출처 증명까지 달고 배포된 keyv 악성 패키지 웜](world/WORLDWIDE.md#keyv-chaindrop-2026-npm-worm) (여러 나라)
- 2026-08-03 [유효한 클라우드 키 하나로 열린 자선단체 약 1,500곳의 자료](world/UK_IRELAND.md#beacon-crm-2026-public-cloud-key) (영국)
- 2026-07-16 [시험 중이던 오픈AI 모델이 격리된 환경을 벗어나 허깅페이스에 침입](world/WORLDWIDE.md#openai-hugging-face-2026-test-escape) (여러 나라)
- 2026-06-17 [클루의 오래된 접속 정보에서 시작된 고객사 세일즈포스 자료 유출](world/WORLDWIDE.md#klue-2026-oauth-tokens) (여러 나라)
- 2026-05-18 [자동으로 업데이트된 편집기 확장 프로그램이 깃허브 내부 코드 유출로 이어진 사고](world/WORLDWIDE.md#github-2026-nx-console-extension) (여러 나라)
- 2026-04-25 [AI 코딩 도구가 작은 회사의 운영 데이터베이스를 지운 사고](world/WORLDWIDE.md#pocketos-2026-ai-agent-deletion) (여러 나라)
- 2026-04-19 [직원 한 명이 쓰던 AI 도구를 거쳐 버셀 고객의 환경변수가 읽힌 사고](world/WORLDWIDE.md#vercel-2026-context-ai-env) (여러 나라)
- 2026-04-03 [캠프파이어 깃허브 인증 정보 유출](world/JAPAN.md#campfire-2026-github-token) (일본)
- 2026-03-24 [파이썬 패키지 사이트에 라이트LLM 악성 버전이 올라온 사고](world/WORLDWIDE.md#litellm-2026-pypi-release) (여러 나라)
- 2026-03-03 [도용된 구글 키로 작은 회사에 거액의 AI 요금이 청구된 사고](world/WORLDWIDE.md#google-gemini-2026-api-key-bills) (여러 나라)
- 2025-12-25 [트러스트월렛 브라우저 확장 프로그램의 악성 업데이트](world/WORLDWIDE.md#trust-wallet-2025-extension-update) (여러 나라)
- 2025-12-11 [라스트패스, 집 컴퓨터가 회사 비밀로 가는 길이 되다](world/UK_IRELAND.md#lastpass-uk-2022-ico-fine) (영국)
- 2025-09-17 [소닉월 클라우드 백업을 쓴 모든 고객의 방화벽 설정 파일 유출](world/WORLDWIDE.md#sonicwall-2025-cloud-backup) (여러 나라)
- 2025-09-15 [개발자 패키지를 타고 스스로 퍼진 웜 '샤이훌루드'](world/WORLDWIDE.md#shai-hulud-2025-npm-worm) (여러 나라)
- 2025-08-27 [앤트로픽, 범죄자 한 명이 Claude Code로 17곳 이상을 협박했다고 발표](world/WORLDWIDE.md#anthropic-2025-ai-run-extortion) (여러 나라)
- 2025-08-26 [채팅 서비스 드리프트에서 훔친 토큰으로 고객사 세일즈포스 자료가 열린 사고](world/WORLDWIDE.md#salesloft-drift-2025-oauth-tokens) (여러 나라)

</details>

### <a id="p07"></a>P07 서명키와 인증서

로그인 토큰이나 프로그램이 진짜라고 증명하는 키가 새어 나간다. 공격자가 아무 회원으로나 로그인하거나, 악성 프로그램을 정상 프로그램처럼 보이게 한다.

**먼저 할 일**

- 서명키에 접근할 수 있는 사람과 서버를 적고, 퇴사자가 알던 키는 바로 바꾼다.
- 새 키와 옛 키를 잠시 함께 쓰다가 옛 키를 끊을 수 있게 만든다.
- 서명이 맞아도 우리가 발급한 기록이 없는 토큰은 거절한다.
- 기기마다 다른 인증서를 쓰고 유효기간을 짧게 한다.

**이 저장소의 대비책: 일부**

- [`signingKeyRing.js`](../reference/backend-node/signingKeyRing.js) `createSigningKeyRing`: 키를 나눠 쓰고, 바꾸고, 바로 끊는다
- [`signingKeyRing.js`](../reference/backend-node/signingKeyRing.js) `createMemoryTokenRegister`: 발급한 적 없는 토큰을 거절한다
- 모자란 점: 로그인 토큰용 키만 다룬다. 배포 프로그램에 서명하는 인증서를 전용 장치에 보관하는 방법은 코드로 담지 못했다.

<details><summary>관련 사고: 한국 5건, 해외 5건</summary>

- 2026-12-30 [브이엔티지 시큐센터 개발 서버 인증정보 악용](korea/2026.md#vntg-2026-dev-server)
- 2025-11 [쿠팡 인증 서명키 탈취와 대규모 개인정보 유출](korea/2025.md#coupang-2025-signing-key)
- 2025-10-17 [정부 온나라시스템 무단 접속과 행정 인증서 유출](korea/2025.md#government-onnara-2025-gpki)
- 2025-09 [KT 불법 초소형 기지국과 무단 소액결제](korea/2025.md#kt-2025-femtocell-micropayment)
- 2025-05-07 [CJ올리브네트웍스 코드서명 인증서 탈취](korea/2025.md#cj-olivenetworks-2025-codesign)
- 2026-12-28 [시트릭스 기기 관리 클라우드에서 고객사의 키와 인증서 복사](world/WORLDWIDE.md#citrix-endpoint-management-2026) (여러 나라)
- 2026-12-07 [NHN테코러스 메일 발송 서비스 침입과 라이브포켓 약 1,040만 건](world/JAPAN.md#nhn-techorus-mmds-2026-mail-delivery) (일본)
- 2026-05-18 [자동으로 업데이트된 편집기 확장 프로그램이 깃허브 내부 코드 유출로 이어진 사고](world/WORLDWIDE.md#github-2026-nx-console-extension) (여러 나라)
- 2025-07-20 [회사가 직접 운영하는 쉐어포인트 서버를 노린 툴셸 공격](world/WORLDWIDE.md#sharepoint-toolshell-2025) (여러 나라)
- 2025-07-01 [팔린 비밀번호로 벌어진 픽스(Pix) 자금 탈취](world/AMERICAS.md#cm-software-2025-sold-password) (브라질)

</details>

### <a id="p08"></a>P08 직원 PC 감염과 사칭

입사지원서로 꾸민 첨부파일, 가짜 사이트, 전산 담당자를 사칭한 전화로 직원 한 명을 속인다. 그 직원의 권한으로 고객 정보가 나간다.

**먼저 할 일**

- 비밀번호, 인증번호, 원격접속을 요구하는 연락은 이미 알고 있던 번호로 다시 걸어 확인한다.
- 웹페이지가 시키는 명령을 복사해 붙여 넣지 않는다.
- 고객 DB에 접속하는 PC로는 메일을 열거나 웹 검색을 하지 않는다. PC를 따로 둘 수 없으면 DB에는 꼭 필요한 사람만, 2단계 인증을 거쳐 들어가게 한다.
- 브라우저에 업무 비밀번호를 저장하지 않는다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제9조 제1항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 악성프로그램을 막는 보안 프로그램을 운영하고, 자동으로 또는 하루 한 번 이상 업데이트해야 한다.

**이 저장소의 대비책: 일부**

- [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md) `## 1. 사칭 연락`: 전 직원 점검표
- [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md) `## 2. 직원 PC`: PC 점검표와 모니터 옆에 붙이는 네 줄
- [`IDENTITY_CHECK.md`](../templates/sme-ops/IDENTITY_CHECK.md) `## 4. 직원이 다른 회사 면접을 볼 때`: 가짜 면접 과제를 회사 PC에서 열지 않게 미리 알리는 글
- [`received_folder_check.py`](../reference/ops-python/received_folder_check.py) `def main`: 받은 개발 폴더에 여는 순간 움직이는 것이 있는지 열기 전에 본다
- [`supply-chain/README.md`](../templates/supply-chain/README.md) `## 모르는 사람에게 폴더를 받았다면`: 받은 폴더를 회사 PC가 아닌 곳에서 여는 순서
- 모자란 점: 대부분 점검표다. PC에 들어온 악성코드를 찾는 프로그램은 이 저장소에 없다.
- **Opus 5.6도 모르는 것:** 잘 만든 사칭에 직원이 절대 속지 않게 하는 방법. 한 사람이 속아도 전체가 열리지 않게 권한을 나누는 것이 지금 아는 최선이다.

<details><summary>관련 사고: 한국 9건, 해외 33건</summary>

- [개인정보보호위원회 결정 2건](KOREA_DECISIONS_2025_2026.md)
- 2026-11-24 [개인정보위 직원을 사칭한 유출 통지 메일 주의](korea/2026.md#pipc-2026-impersonation-mail)
- 2026-07-16 [AI 개발도구로 위장한 악성코드](korea/2026.md#kisa-2026-fake-ai-dev-tools)
- 2026-04-23 [듀오 회원 DB 유출](korea/2026.md#duo-2025-member-db)
- 2026-04-16 [IT 유지보수업체를 거친 중소기업 랜섬웨어](korea/2026.md#midnight-endpoint-2026-sme-ransomware)
- 2026-04-09 [크리스티스, 전화에 속은 전산 창구가 비밀번호를 바꿔 줌](korea/2026.md#christies-2024-helpdesk-vishing)
- 2026-01 [광주지검 압수 비트코인 피싱 탈취](korea/2026.md#gwangju-prosecutors-2025-btc-phishing)
- 2025-10-23 [인크루트 이력서 대량 유출](korea/2025.md#incruit-2025-resume)
- 2025-05 [디올·티파니·루이비통 고객관리 SaaS 유출](korea/2025.md#lvmh-brands-2025-saas)
- 2025-04 [보험대리점 전산업체를 통한 해킹](korea/2025.md#ga-genexon-2025-vendor)
- 2026-12-17 [존재하지 않는 회사 CITA Lab](world/AMERICAS.md#fbi-2026-cita-lab-fake-company) (미국)
- 2026-11-25 [가짜 채용 면접에서 시작된 원패스워드 고객 기록 유출](world/WORLDWIDE.md#1password-2026-fake-interview) (여러 나라)
- 2026-11-12 [페이스스틸러: 아는 얼굴이 나오는 가짜 화상회의](world/AMERICAS.md#facestealer-2026-fake-video-meetings) (미국)
- 2026-10-29 [바이낸스 출금 시스템을 통한 도난](world/WORLDWIDE.md#binance-2026-withdrawal-system) (여러 나라)
- 2026-10-08 [다이이치코쇼: 위탁업체 컴퓨터 한 대 감염](world/JAPAN.md#daiichikosho-2026-contractor-pc) (일본)
- 2026-10-06 [진짜 에이소스 앱에 뜬 협박 메시지](world/UK_IRELAND.md#asos-2026-push-notification) (영국)
- 2026-10 [해킹된 웹사이트 100여 곳에 뜬 가짜 로봇 확인 화면](world/EUROPE.md#ukraine-2026-fake-check-websites) (우크라이나)
- 2026-09-18 [개발자 PC를 감염시키는 가짜 채용 면접](world/WORLDWIDE.md#waterplum-2026-fake-job-interviews) (여러 나라)
- 2026-08-28 [중고 의류점 카인드오르: 가짜 메일로 쇼핑몰 관리 계정 도난](world/JAPAN.md#kindal-2026-shop-staff-account-phishing) (일본)
- 2026-07-16 [통신사 대리점을 속인 가짜 기술지원 직원](world/EUROPE.md#wind-tre-2026-shop-impersonation) (이탈리아)
- 2026-07-14 [트루스테이지, 백업까지 피해를 봐 복구에 몇 달](world/AMERICAS.md#trustage-2026-backup-hit) (미국)
- 2026-06-25 [이시가키시립중학교 가짜 기술지원 사기로 원격조종 피해](world/JAPAN.md#ishigaki-junior-high-2026-support-scam) (일본)
- 2026-06-17 [가짜 은행 전화로 비어 버린 회사 계좌](world/ASIA_OCEANIA_AFRICA.md#jormid-electrical-2026-fake-bank-call) (남아프리카공화국)
- 2026-06-02 [울트라휴먼, 감염된 노트북에서 훔친 로그인 정보](world/ASIA_OCEANIA_AFRICA.md#ultrahuman-2026-infected-laptop) (인도)
- 2026-05-11 [수도회사, 20개월 동안 들키지 않은 침입자](world/UK_IRELAND.md#south-staffordshire-water-2020-ico-fine) (영국)
- 2026-04-30 [영국 정부 2025/26 조사, 작은 회사를 향한 공격](world/UK_IRELAND.md#uk-breaches-survey-2026-small-firms) (영국)
- 2026-03-31 [대표 관리자 계정으로 axios 악성 버전이 배포된 사고](world/WORLDWIDE.md#axios-2026-npm-hijack) (여러 나라)
- 2026-03-14 [네덜란드 에퍼시의 가짜 화면 속임수와 자료 절도](world/EUROPE.md#epe-2026-clickfix) (네덜란드)
- 2026-02-19 [작은 치료 기관, 메일 계정 하나가 뚫려 10만 3천 달러 합의](world/AMERICAS.md#top-of-the-world-2026-hipaa) (미국)
- 2026-02-12 [네덜란드 통신사 오디도 고객정보 절도](world/EUROPE.md#odido-2026-customer-service) (네덜란드)
- 2026-01-29 [프랑스 공공 고용센터 프랑스 트라바유 과징금](world/EUROPE.md#france-travail-2026-cnil-fine) (프랑스)
- 2025-12-23 [손님을 속이는 데 쓰인 호텔 계정 탈취](world/WORLDWIDE.md#hotels-2025-hijacked-booking-accounts) (여러 나라)
- 2025-12-11 [라스트패스, 집 컴퓨터가 회사 비밀로 가는 길이 되다](world/UK_IRELAND.md#lastpass-uk-2022-ico-fine) (영국)
- 2025-11-25 [은행 직원인 척하는 전화](world/AMERICAS.md#fbi-2025-fake-bank-support) (미국)
- 2025-11-04 [니혼게이자이신문 슬랙 무단 로그인](world/JAPAN.md#nikkei-2025-slack) (일본)
- 2025-11 [스포츠우드, 작은 마을이 학교에 줄 돈을 사기범에게 보냈다](world/AMERICAS.md#spotswood-2025-wire-fraud) (미국)
- 2025-10-15 [외주 업체 캐피타, 58시간 동안 답이 없던 보안 경고](world/UK_IRELAND.md#capita-2023-ico-fine) (영국)
- 2025-10-09 [직원 포털을 통해 빼돌린 급여](world/AMERICAS.md#us-universities-2025-payroll-redirect) (미국)
- 2025-08 [미국 네바다주, 검색 광고가 가짜 관리 프로그램으로 이어졌다](world/AMERICAS.md#nevada-2025-fake-admin-tool) (미국)
- 2025-07 [콴타스 상담센터, 가짜 전산 지원 전화로 고객 시스템이 열림](world/ASIA_OCEANIA_AFRICA.md#qantas-2025-contact-centre-vishing) (호주)
- 2025-06-13 [웨스트젯, 직원 사칭으로 2단계 인증을 통과](world/AMERICAS.md#westjet-2025-employee-impersonation) (캐나다)
- 2025-04-28 [노바스코샤 전력, 팝업 클릭 5주 뒤 랜섬웨어](world/AMERICAS.md#nova-scotia-power-2025-fake-update) (캐나다)
- 2025-02-21 [서명 화면을 바꿔치기한 바이비트 도난](world/ASIA_OCEANIA_AFRICA.md#bybit-2025-signing-screen) (아랍에미리트)

</details>

### <a id="p09"></a>P09 클라우드 서비스(SaaS) 권한을 속여 얻기

전산 담당자를 사칭한 전화로 직원이 외부 앱 연결을 허용하게 만든다. 비밀번호를 몰라도 고객관리 서비스의 자료를 통째로 내려받는다.

**먼저 할 일**

- 외부 앱 연결은 관리자만 승인할 수 있게 바꾼다.
- 회사 주소에서만 로그인되게 하고, 대량 내보내기를 막거나 알림을 켠다.
- 연결된 앱 목록을 분기마다 보고 쓰지 않는 것을 끊는다.

**이 저장소의 대비책: 일부**

- [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md) `## 3. 클라우드 서비스(SaaS) 설정`: SaaS 설정 점검표
- 모자란 점: 서비스마다 메뉴가 달라 자동으로 점검하는 코드는 없다.

<details><summary>관련 사고: 한국 1건, 해외 2건</summary>

- [개인정보보호위원회 결정 1건](KOREA_DECISIONS_2025_2026.md)
- 2025-05 [디올·티파니·루이비통 고객관리 SaaS 유출](korea/2025.md#lvmh-brands-2025-saas)
- 2026-02-12 [네덜란드 통신사 오디도 고객정보 절도](world/EUROPE.md#odido-2026-customer-service) (네덜란드)
- 2025-07 [콴타스 상담센터, 가짜 전산 지원 전화로 고객 시스템이 열림](world/ASIA_OCEANIA_AFRICA.md#qantas-2025-contact-centre-vishing) (호주)

</details>

### <a id="p10"></a>P10 내부 직원과 퇴사자

권한이 있는 직원이 업무와 상관없이 정보를 조회해 넘긴다. 또는 퇴사한 사람이 알던 키가 그대로 살아 있다.

**먼저 할 일**

- 고객 연락처는 가려서 보여 주고, 전체를 보려면 이유를 적게 한다.
- 한 사람이 하루에 볼 수 있는 인원을 정한다.
- 누가 무엇을 봤는지 남기고 달마다 확인한다.
- 퇴사하는 날 계정을 잠그고, 그 사람이 알던 키를 바꾼다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제5조 제2항\~제4항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 맡은 일이 바뀌면 지체 없이 권한을 바꾸거나 없애고, 그 내역을 3년 이상 보관해야 한다. 계정은 정당한 사유가 없으면 사람마다 따로 주고 함께 쓰지 않게 해야 한다.

**이 저장소의 대비책: 일부**

- [`bulkReadGuard.js`](../reference/backend-node/bulkReadGuard.js) `createBulkReadGuard`: 직무별로 볼 수 있는 인원을 제한한다
- [`auditChain.js`](../reference/backend-node/auditChain.js) `createAuditChain`: 조회 기록을 고치면 드러나게 남긴다
- [`access_log_review.py`](../reference/ops-python/access_log_review.py) `def unusual`: 조회 기록에서 밤늦은 조회와 너무 많은 조회를 골라 준다
- [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) `def _who_rules`: 퇴사자에게 남은 계정과 키를 찾는다
- 모자란 점: 프로그램은 이상한 조회를 골라 줄 뿐이다. 정당한 일이었는지는 사람이 물어봐야 한다.
- **Opus 5.6도 모르는 것:** 권한이 있는 직원이 화면을 휴대전화로 찍거나 손으로 옮겨 적는 것을 확실히 막는 방법.

<details><summary>관련 사고: 한국 5건, 해외 9건</summary>

- [개인정보보호위원회 결정 3건](KOREA_DECISIONS_2025_2026.md#p10)
- 2026-12-09 [KISA 침해사고 급증 기업 점검 권고](korea/2026.md#kisa-2026-credential-api-advisory)
- 2026-07-06 [퇴사자가 남아 있던 관리자 계정으로 회원 명단 내려받음](korea/2026.md#maengho-2024-former-employee)
- 2025-12-23 [신한카드 가맹점 대표자 정보 내부 유출](korea/2025.md#shinhan-card-2025-merchant-insider)
- 2025-11 [쿠팡 인증 서명키 탈취와 대규모 개인정보 유출](korea/2025.md#coupang-2025-signing-key)
- 2025-03-27 [우리카드 가맹점주 정보 무단 이용](korea/2025.md#woori-card-2025-merchant-data)
- 2026-12-04 [쇼프라이트, 여러 직원이 같이 쓰면서 한 번도 바꾸지 않은 비밀번호](world/ASIA_OCEANIA_AFRICA.md#shoprite-2026-shared-password-order) (남아프리카공화국)
- 2026-08-31 [은행 돈을 훔친 혐의를 받는 전 IT 인턴](world/ASIA_OCEANIA_AFRICA.md#cabs-2026-former-intern) (짐바브웨)
- 2026-05-06 [가짜 이름으로 채용된 원격 직원](world/AMERICAS.md#us-doj-2026-laptop-farms) (미국)
- 2026-04-04 [연합병원, 외주 개발자가 환자 정보를 내보냄](world/ASIA_OCEANIA_AFRICA.md#united-christian-hospital-2026-contractor) (홍콩)
- 2026-02-25 [도코로자와시에 대한 지도, 직원의 개인정보 부정 취득](world/JAPAN.md#ppc-tokorozawa-2026-unread-logs) (일본)
- 2025-12 [미국 FTC의 일루미네이트 에듀케이션 명령, 퇴사자 계정이 살아 있었다](world/AMERICAS.md#illuminate-education-2026-ftc-order) (미국)
- 2025-08-21 [아다스트리아와 마이 주얼리, 2단계 인증 없는 관리자 계정](world/ASIA_OCEANIA_AFRICA.md#adastria-kwongs-hk-2025-retailers) (홍콩)
- 2025-07-01 [팔린 비밀번호로 벌어진 픽스(Pix) 자금 탈취](world/AMERICAS.md#cm-software-2025-sold-password) (브라질)
- 2025-05-15 [코인베이스, 상담 직원이 돈을 받고 고객 정보를 넘겼다](world/AMERICAS.md#coinbase-2025-bribed-support) (미국)

</details>

### <a id="p11"></a>P11 위탁업체와 유지보수 업체

우리 회사가 아니라 전산, 호스팅, 문자 발송, 결제 연동 업체가 뚫려서 우리 고객 정보가 나간다.

**먼저 할 일**

- 업체마다 넘긴 정보, 접속 권한, 계약이 끝나는 날을 목록에 적는다.
- 업체 접속은 필요한 시간에만 열고, 사람마다 따로 계정을 준다.
- 계약서에 사고를 알면 24시간 안에 알린다는 문장과 끝나면 지운다는 문장을 넣는다.
- 업체에 넘기는 정보를 꼭 필요한 것으로 줄인다.
- 계약이 끝난 업체마다 명단, 상담 기록, 통화 녹음, 백업, 로그가 남아 있는지 묻고 지웠다는 확인서를 받는다.
- 업체의 메일과 작업 문서에도 실제 고객 명단을 남기지 않게 한다.

**법이 이미 요구하는 것**

- [개인정보 보호법 제26조](https://www.law.go.kr/%EB%B2%95%EB%A0%B9/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EB%B3%B4%ED%98%B8%EB%B2%95/%EC%A0%9C26%EC%A1%B0): 개인정보를 다루는 일을 맡기려면 정해진 내용을 담은 문서로 해야 하고, 업체를 교육하고 감독해야 한다. 업체가 이 법을 어겨 생긴 손해배상책임에서는 업체를 우리 직원으로 본다.

**이 저장소의 대비책: 일부**

- [`VENDOR_CLAUSES.md`](../templates/sme-ops/VENDOR_CLAUSES.md) `### 제6조 사고 알림`: 계약서에 넣을 문장과 질문표
- [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) `def _vendor_rules`: 계약이 끝났는데 남은 권한을 찾는다
- [`remote-access/README.md`](../templates/remote-access/README.md) `## 4. 유지보수 업체의 접속`: 업체 원격접속을 필요할 때만 여는 방법
- 모자란 점: 문장과 점검 도구만 있다. 업체가 실제로 지키는지는 물어보고 증거를 받아야 한다.
- **Opus 5.6도 모르는 것:** 작은 회사가 업체 내부의 실제 보안 상태를 밖에서 확실하게 확인하는 방법.

<details><summary>관련 사고: 한국 57건, 해외 83건</summary>

- [개인정보보호위원회 결정 6건](KOREA_DECISIONS_2025_2026.md#p11)
- 2027-01-01 [물류대행사 시스템 침해와 쇼핑몰 고객 배송정보 유출](korea/2027.md#fassto-2026-fulfillment-wms)
- 2026-12-31 [메일 발송 대행사 서버 불법 접근과 고객사의 유출 가능성 안내](korea/2026.md#cheomsoft-2026-mymailer)
- 2026-12-31 [8년 전 행사 신청 자료가 다른 기관 서버에서 발견됨](korea/2026.md#donga-univ-2026-marathon-data)
- 2026-12-31 [서울대 구글 메일 유지보수 업체 해킹](korea/2026.md#snu-2026-mail-vendor)
- 2026-12-30 [경기도 장애인 기회소득 용역업체 침해](korea/2026.md#gyeonggi-2026-disability-vendor)
- 2026-12-28 [CU 점포 관리 앱의 점주·근무자 정보 유출](korea/2026.md#cu-school-2026-store-staff)
- 2026-12-28 [매트릭스클라우드 콜센터 솔루션 해킹](korea/2026.md#matrixcloud-2026-callback)
- 2026-12-27 [LG CNS 기술지원 시스템 침해와 고객사 유출](korea/2026.md#lg-cns-2026-gcss)
- 2026-12-27 [토스 임직원 정보 유출(외부 보안업체 경유)](korea/2026.md#toss-2026-security-vendor)
- 2026-12-24 [배송관리 앱 오류 기록에 남은 주소와 공동현관 정보 유출](korea/2026.md#fleetune-2026-delivery-error-logs)
- 2026-12-21 [병원 결제 위탁사 SmartRPA 무단 접근](korea/2026.md#hospital-payment-2026-smartrpa)
- 2026-12-12 [카드 결제 대행사의 가맹점 직원 정보 유출과 지역화폐 카드정보 유출 의심](korea/2026.md#nice-2026-merchant-services)
- 2026-12-11 [보험대리점 영업지원시스템 '웹곰스' 무단 접속](korea/2026.md#global-financial-sales-2026-webgoms)
- 2026-12-11 [그린피스, 계약이 끝난 콜센터 업체에 남은 상담 이력 유출](korea/2026.md#greenpeace-korea-2026-metam-leftover)
- 2026-12-10 [믹스패널 침해로 국내 서비스 이용자 정보 유출](korea/2026.md#mixpanel-2026-taling-likey)
- 2026-12-08 [병·의원 대상 나이트스파이어 랜섬웨어](korea/2026.md#small-clinics-2026-nightspire)
- 2026-12-07 [로컬푸드 시스템 위탁업체 서버 침입과 농가 정보 유출](korea/2026.md#happyict-2026-localfood)
- 2026-12-06 [NHN클라우드 침해와 페이코 606만 명 유출](korea/2026.md#nhn-cloud-payco-2026-breach)
- 2026-12-04 [효성에프엠에스 연동정보 노출과 메뉴잇 고객 유출](korea/2026.md#hyosung-fms-2026-menuit)
- 2026-12-03 [에어스메디컬 원격지원 경로로 고객지원 메일·파일 유출](korea/2026.md#airsmed-2026-remote-support)
- 2026-12-03 [솔트웨어 핏클라우드 고객사 AWS 무단 접근](korea/2026.md#saltware-fitcloud-2026-aws-keys)
- 2026-12-02 [식당 태블릿 주문 서비스의 점주 계정과 손님 번호 유출](korea/2026.md#torder-2026-store-accounts)
- 2026-12 [옵스나우 클라우드 연동정보 유출](korea/2026.md#opsnow-2026-cloud-integration)
- 2026-11-28 [평강제일교회 위탁업체 작업 문서 유출과 교회 서버 침입](korea/2026.md#pyungkang-church-2026-work-documents)
- 2026-11-26 [다나와 서비스 중단과 쇼핑몰 제작 서비스 메이크샵 회원정보 유출](korea/2026.md#connectwave-2026-danawa-makeshop)
- 2026-11-18 [KG에듀원 옛 교육이력 사이트 유출](korea/2026.md#kgeduone-2026-legacy-site)
- 2026-11-16 [보험중개사 두 곳의 단체보험 청구 시스템 유출](korea/2026.md#lk-hws-insurance-brokers-2026)
- 2026-11-13 [정부 창업 지원사업에 참여한 AI 서비스 '로폼' 이용자 2만여 명 정보 유출](korea/2026.md#amicuslex-2026-lawform)
- 2026-11-12 [멀티캠퍼스 온라인 직원교육 서비스 유출](korea/2026.md#multicampus-2026-learning-platform)
- 2026-11-12 [삼양그룹 쓰지 않는 서버를 통한 유출](korea/2026.md#samyang-2022-idle-server)
- 2026-11-09 [클로드 국내 기업 계정 정보 유출 신고](korea/2026.md#anthropic-claude-2026-korean-business-accounts)
- 2026-11 [다우오피스 PC 메신저 업데이트로 악성 파일 배포](korea/2026.md#daouoffice-2026-messenger-update)
- 2026-11 [대학 연구관리시스템(rERP) 등 연쇄 해킹](korea/2026.md#universities-2026-rerp)
- 2026-10-29 [다우오피스 그룹웨어 취약점 악용](korea/2026.md#daouoffice-2026-groupware-zero-day)
- 2026-10-18 [더존비즈온 내부 시스템·백업서버 침해](korea/2026.md#douzone-bizon-2026-vpn-backup)
- 2026-09-28 [한국은행 연수 위탁업체 깃허브 침해](korea/2026.md#bok-vendor-2026-github)
- 2026-09-23 [도메인·호스팅 업체의 고객 연락처 유출](korea/2026.md#gabia-2026-request-validation)
- 2026-09 [맑은소프트 온라인 교육 플랫폼 유출](korea/2026.md#malgnsoft-2026-lms)
- 2026-08-31 [이프랜드 이벤트 사이트 관리자 페이지 검색 노출](korea/2026.md#atoz-skt-ifland-event-admin-exposure)
- 2026-08-28 [배달대행 플랫폼 침해와 가맹점·주문 고객 정보 유출](korea/2026.md#fly-delivery-2026-platform-breach)
- 2026-08-27 [국가아동권리보장원 저장매체 분실 제재](korea/2026.md#ncrc-2026-lost-media)
- 2026-08-20 [민간 품질 인증기관 서버 해킹](korea/2026.md#private-ca-2026-businesscard)
- 2026-07-16 [고도몰 진단 기능 무인증 노출](korea/2026.md#nhn-commerce-2026-godomall-diagnostic)
- 2026-07-09 [약국 처방전 인식 서비스 침해](korea/2026.md#cresoty-2026-prescription-scan)
- 2026-07-03 [개발업체 직원이 남겨 둔 은행 고객정보가 개발자 사이트에 올라감](korea/2026.md#woori-nft-2026-subcontractor)
- 2026-06-26 [한국식품산업협회 교육시스템 회원정보 유출](korea/2026.md#kfia-2026-education-vendor)
- 2026-05-14 [보람상조 고객정보 유출 제재](korea/2026.md#boram-2024-sqli)
- 2026-04-16 [IT 유지보수업체를 거친 중소기업 랜섬웨어](korea/2026.md#midnight-endpoint-2026-sme-ransomware)
- 2026-01-29 [구형 쇼핑몰 솔루션 e나무 SQL 인젝션](korea/2026.md#nhn-commerce-2024-enamu-sqli)
- 2025-12-29 [대한항공 기내식 협력사 해킹과 임직원 정보 유출](korea/2025.md#korean-air-2025-kcnd-supplier)
- 2025-10-23 [한양CC·서울CC 회원정보 유출](korea/2025.md#hanyang-seoul-cc-2025-shared-account)
- 2025-10 [SK쉴더스 직원 메일함을 통한 고객사 자료 유출](korea/2025.md#sk-shieldus-2025-mailbox)
- 2025-09 [전산 위탁사 침해로 번진 자산운용사 연쇄 랜섬웨어](korea/2025.md#gjtec-2025-asset-managers-ransomware)
- 2025-07-04 [써클차트 회원 6만 5,964명 유출](korea/2025.md#kmca-circlechart-2025-backup-table)
- 2025-05-16 [아디다스 고객센터 위탁업체 통한 유출](korea/2025.md#adidas-korea-2025-cs-vendor)
- 2025-04-11 [전산 용역업체 저장장치에서 개인정보 57만 건 유출](korea/2025.md#misotech-2025-vendor-nas)
- 2025-04 [보험대리점 전산업체를 통한 해킹](korea/2025.md#ga-genexon-2025-vendor)
- 2026-12-24 [전자서명 업체를 통해 새어 나간 엔데사 고객정보](world/EUROPE.md#endesa-2026-signature-supplier) (스페인)
- 2026-12-24 [쇼핑몰 제작 서비스 숍서브 전면 중단](world/JAPAN.md#estore-shopserve-2026-christmas-shutdown) (일본)
- 2026-12-24 [NHG 헬스, 설문 서비스와 연결된 약점이 의심되는 고객 관리 시스템 무단 접근](world/ASIA_OCEANIA_AFRICA.md#nhg-health-2026-survey-service) (싱가포르)
- 2026-12-23 [잔파라: 사이트 제작 위탁업체의 개발 환경을 거친 침입](world/JAPAN.md#janpara-2026-contractor-dev-environment) (일본)
- 2026-12-23 [일본 켄터키: 쓰고 있던 자료 분석 서비스에서 앱 회원 정보 유출 가능성](world/JAPAN.md#kfc-japan-2026-analytics-service) (일본)
- 2026-12-23 [머니그램, 전산 상담 창구가 사칭범에게 로그인을 초기화해 줘 제재금](world/AMERICAS.md#moneygram-2026-helpdesk-reset) (미국)
- 2026-12-18 [노지마: 사내 자료 분석용 시스템에서 회원정보 유출](world/JAPAN.md#nojima-2026-analysis-system) (일본)
- 2026-12-15 [덴산시스템: 결제를 이어 주는 서버의 설정 빈틈](world/JAPAN.md#densan-system-2026-payment-gateway) (일본)
- 2026-12-14 [오나마에닷컴 임대 서버와 코노하 윙, 전체 서버 중단과 재구축](world/JAPAN.md#gmo-internet-2026-rental-server-rebuild) (일본)
- 2026-12-11 [행사 운영 서비스 eventos 관리 화면 침입](world/JAPAN.md#bravesoft-eventos-2026-admin-keys) (일본)
- 2026-12-11 [NemesIIS 결함 공개 직후 공격받은 일본 업무용 서비스 두 곳](world/JAPAN.md#nemesiis-japan-2026-weekly-update) (일본)
- 2026-12-10 [욧포, 쇼핑몰 후기 서비스에서 빠져나간 구매자 정보](world/WORLDWIDE.md#yotpo-2026-shop-review-widget) (여러 나라)
- 2026-12-09 [캠핑장 예약 프로그램의 옛 코드로 생긴 유출](world/EUROPE.md#tommy-booking-2026-old-code) (네덜란드)
- 2026-12-07 [NHN테코러스 메일 발송 서비스 침입과 라이브포켓 약 1,040만 건](world/JAPAN.md#nhn-techorus-mmds-2026-mail-delivery) (일본)
- 2026-12-03 [쇼핑몰 시스템 마블 ASP 무단 접속](world/JAPAN.md#iid-marble-asp-2026-checkout-tampering) (일본)
- 2026-12-02 [CBT솔루션즈: 밖에서 바꿔 버린 수험생 로그인 정보](world/JAPAN.md#cbt-solutions-2026-login-rewrite) (일본)
- 2026-12 [기프트카드 처리 업체 인터솔브 공격으로 카드 사용 중단](world/EUROPE.md#intersolve-2026-gift-cards) (네덜란드)
- 2026-11-25 [벨기에 재활용장, 많은 지자체의 주민 정보가 서버 한 대에 모여 있던 사고](world/EUROPE.md#flemish-recycling-parks-2026-shared-server) (벨기에)
- 2026-11-25 [스키장 출입 게이트 시스템 랜섬웨어 감염](world/JAPAN.md#ppc-2026-ski-gate-open-rdp) (일본)
- 2026-11-25 [삿도라: 위탁업체가 고객 정보를 실수로 공개 공간에 넣음](world/JAPAN.md#satudora-cyberagent-2026-public-storage) (일본)
- 2026-11-24 [페이나우 전자영수증, 입구 하나를 막고 아흐레 뒤 또 하나를 발견](world/ASIA_OCEANIA_AFRICA.md#paynow-einvoice-2026-second-path) (대만)
- 2026-11-20 [메루카리: AI 기능 위탁업체에서 유출됐을 가능성](world/JAPAN.md#mercari-2026-notion-ai-subprocessor) (일본)
- 2026-11-16 [옵티마이즐리 스크립트에 들어간 악성 코드가 178개 기관의 방문자에게 전달된 사고](world/WORLDWIDE.md#optimizely-2026-injected-script) (여러 나라)
- 2026-11-16 [아일랜드 신용조합, 조합원 로그인 하나로 접근한 송금 상대 정보](world/UK_IRELAND.md#wellington-it-2026-credit-unions) (아일랜드)
- 2026-11-13 [고객 분석 서비스 KARTE 무단 접속](world/JAPAN.md#plaid-karte-2026-saas-breach) (일본)
- 2026-11-12 [주문 관리 서비스 고쿠시스템 주문 자료 유출](world/JAPAN.md#goqsystem-2026-order-management) (일본)
- 2026-11-12 [주소 숫자만 바꾸면 남의 검사 결과가 보인 영상의학 센터](world/EUROPE.md#matera-radiology-2026-report-links) (이탈리아)
- 2026-11-11 [CSC텔레콤, 문자메시지 1억 2,500만 건이 든 데이터베이스가 열려 있던 사고](world/EUROPE.md#csc-telecom-2026-open-sms-database) (라트비아)
- 2026-11-11 [스크린커넥트, 빈 키를 받아들인 추가 기능이 의심되는 공격](world/WORLDWIDE.md#screenconnect-2026-addon-blank-key) (여러 나라)
- 2026-11-10 [일본상공회의소: 인터넷 시험 관리 시스템에 심어진 악성 파일](world/JAPAN.md#jcci-2026-net-exam-system) (일본)
- 2026-11-09 [보안이 부족한 프랑스 지방 공공기관에 과징금 10건](world/EUROPE.md#french-local-authorities-2026-cnil-fines) (프랑스)
- 2026-11-02 [베겟, 클라우드와 함께 백업까지 지워진 호스팅 회사](world/EUROPE.md#beget-2026-cloud-wiped) (러시아)
- 2026-11 [사이버비즈, 분석 서비스 접속키가 새어 여러 쇼핑몰 주문이 영향을 받음](world/ASIA_OCEANIA_AFRICA.md#cyberbiz-2026-analytics-key) (대만)
- 2026-10-29 [메일 발송 서비스 "아라라 메시지" 대량 유출](world/JAPAN.md#arara-2026-mail-delivery-sqli) (일본)
- 2026-10-20 [2012년에 만든 시험 계정, 비밀번호는 Password1](world/UK_IRELAND.md#ogi-data-cymru-2024-test-account) (영국)
- 2026-10-16 [소아 진료 네트워크와 전산 관리업체가 함께 제재](world/AMERICAS.md#bchp-xtium-2026-it-provider) (미국)
- 2026-10-16 [홈페이지 제작 서비스 스튜디오의 클라우드 침입](world/JAPAN.md#studio-2026-site-builder-cloud-credentials) (일본)
- 2026-10-15 [구시로시 학습용 단말기 위탁업체의 계정 정보 유출 가능성](world/JAPAN.md#kushiro-schools-portus-2026-accounts) (일본)
- 2026-10-15 [산부인과용 예약 시스템 앳링크 정보 유출](world/JAPAN.md#medley-atlink-2026-clinic-booking) (일본)
- 2026-10-08 [다이이치코쇼: 위탁업체 컴퓨터 한 대 감염](world/JAPAN.md#daiichikosho-2026-contractor-pc) (일본)
- 2026-10-07 [IDCF 클라우드 랜섬웨어 피해](world/JAPAN.md#idc-frontier-2026-cloud-ransomware) (일본)
- 2026-10-06 [광고 대행사 솔티독의 구글 광고 관리 계정 탈취](world/JAPAN.md#saltydog-2026-google-ads-manager) (일본)
- 2026-10-05 [스칼라커뮤니케이션즈의 두 차례 침해와 손보재팬](world/JAPAN.md#scala-2026-i-ask-i-entry) (일본)
- 2026-10-05 [야키니쿠킹: 앱에 등록된 정보 거의 모두 유출](world/JAPAN.md#yakiniku-king-monogatari-2026-app) (일본)
- 2026-09-02 [클라우드 쇼핑몰 시스템과 이를 쓰는 가게 여섯 곳에 대한 지도](world/JAPAN.md#ppc-2026-cloud-cart-sql-injection) (일본)
- 2026-09-02 [남아 있던 시험용 VPN 계정으로 침입](world/JAPAN.md#ppc-2026-leftover-test-vpn-account) (일본)
- 2026-08-17 [사쿠라인터넷: 임대 서버와 고객 관리 시스템 침입](world/JAPAN.md#sakura-internet-2026-rental-server) (일본)
- 2026-08-12 [화이트에센스: 예약 사이트의 약점에서 핵심 시스템까지](world/JAPAN.md#white-essence-2026-booking-site) (일본)
- 2026-08-03 [유효한 클라우드 키 하나로 열린 자선단체 약 1,500곳의 자료](world/UK_IRELAND.md#beacon-crm-2026-public-cloud-key) (영국)
- 2026-08-02 [전산 관리 업체의 원격관리 도구를 통해 고객사 컴퓨터가 열린 사고](world/WORLDWIDE.md#n-able-n-central-2026-bypass) (여러 나라)
- 2026-08-01 [쇼핑몰 구축 서비스 숍서브 대규모 유출](world/JAPAN.md#estore-shopserve-2026-app-flaw) (일본)
- 2026-07-16 [통신사 대리점을 속인 가짜 기술지원 직원](world/EUROPE.md#wind-tre-2026-shop-impersonation) (이탈리아)
- 2026-06-10 [지우지 않은 옛 쇼핑몰을 통한 표 구매자 정보 유출](world/JAPAN.md#ppc-2026-forgotten-old-shop) (일본)
- 2026-06-08 [규슈전력송배전 백업 저장장치 행방불명](world/JAPAN.md#kyuden-td-2026-lost-drive) (일본)
- 2026-04-30 [영국 정부 2025/26 조사, 작은 회사를 향한 공격](world/UK_IRELAND.md#uk-breaches-survey-2026-small-firms) (영국)
- 2026-04-23 [야우얏췬 가든시티 클럽, 낡은 원격 접속 프로그램이 입구가 됨](world/ASIA_OCEANIA_AFRICA.md#yau-yat-chuen-club-2026-remote-tool) (홍콩)
- 2026-04-20 [잘못 보낸 관리비 정산서를 신고하지 않은 공동주택에 과징금](world/EUROPE.md#polish-housing-community-2026-no-notice) (폴란드)
- 2026-04-04 [연합병원, 외주 개발자가 환자 정보를 내보냄](world/ASIA_OCEANIA_AFRICA.md#united-christian-hospital-2026-contractor) (홍콩)
- 2026-04-03 [YCC정보시스템, 지방자치단체 위탁업체 랜섬웨어 공격](world/JAPAN.md#ycc-information-system-2026-municipal-vendor) (일본)
- 2026-02-13 [일본의과대학 무사시코스기병원 간호사 호출 서버 공격](world/JAPAN.md#nms-musashikosugi-hospital-2026-nursecall) (일본)
- 2026-02-03 [아나부키하우징서비스 시영주택 입주자 정보 유출](world/JAPAN.md#anabuki-housing-matsuyama-2026-public-housing) (일본)
- 2026-02-02 [일부 이용자의 노트패드++ 업데이트가 가짜 서버로 돌려진 사고](world/WORLDWIDE.md#notepad-plus-plus-2025-update-hijack) (여러 나라)
- 2026-01-29 [프랑스 공공 고용센터 프랑스 트라바유 과징금](world/EUROPE.md#france-travail-2026-cnil-fine) (프랑스)
- 2026-01-13 [스마레지 연동 앱 고객 정보 유출](world/JAPAN.md#coastline-2026-smaregi-app) (일본)
- 2026-01-08 [에어 시노유로 여행사, 낡은 서버와 책임자 부재, 사라진 접속 기록](world/ASIA_OCEANIA_AFRICA.md#air-sino-euro-2026-travel-agency) (싱가포르)
- 2026-01 [매니지 마이 헬스, 환자 계정 하나로 수천 명의 문서가 열림](world/ASIA_OCEANIA_AFRICA.md#manage-my-health-2025-patient-portal) (뉴질랜드)
- 2025-12 [700크레딧, 7월에 해킹된 연동 업체가 알리지 않았다고 설명](world/AMERICAS.md#700credit-2025-partner-api) (미국)
- 2025-12 [마퀴스, 소프트웨어 업체 한 곳에서 은행 74곳 이상의 고객 정보 유출](world/AMERICAS.md#marquis-2025-firewall-vendor) (미국)
- 2025-11-14 [도카이대학 위탁업체가 가져간 자료 유출](world/JAPAN.md#tokai-university-2025-vendor-copy) (일본)
- 2025-10-19 [아스쿨 랜섬웨어 피해](world/JAPAN.md#askul-2025-ransomware) (일본)
- 2025-10-03 [디스코드, 고객 상담 과정에서 낸 신분증 사진 유출](world/AMERICAS.md#discord-2025-support-vendor-ids) (미국)
- 2025-08-01 [태국 병원, 환자 기록이 과자 포장지가 됨](world/ASIA_OCEANIA_AFRICA.md#thailand-2025-hospital-paper-records) (태국)
- 2025-08 [네덜란드 검진 검사기관의 환자 정보 절도](world/EUROPE.md#clinical-diagnostics-2025-lab) (네덜란드)
- 2025-08 [스웨덴 인사관리 소프트웨어 업체 Miljödata 침해](world/EUROPE.md#miljodata-2025-hr-supplier) (스웨덴)
- 2025-07-01 [팔린 비밀번호로 벌어진 픽스(Pix) 자금 탈취](world/AMERICAS.md#cm-software-2025-sold-password) (브라질)
- 2025-07 [콴타스 상담센터, 가짜 전산 지원 전화로 고객 시스템이 열림](world/ASIA_OCEANIA_AFRICA.md#qantas-2025-contact-centre-vishing) (호주)
- 2025-05-15 [코인베이스, 상담 직원이 돈을 받고 고객 정보를 넘겼다](world/AMERICAS.md#coinbase-2025-bribed-support) (미국)
- 2025-04-22 [막스앤스펜서, 사칭에 이은 랜섬웨어 피해](world/UK_IRELAND.md#marks-and-spencer-2025-impersonation) (영국)
- 2025-04-15 [IIJ 시큐어MX 서비스 무단 접속](world/JAPAN.md#iij-2025-secure-mx) (일본)
- 2025-03-27 [추가 인증 없는 계정 하나로 과징금을 낸 의료 소프트웨어 회사](world/UK_IRELAND.md#advanced-software-2022-ico-fine) (영국)
- 2025-03-19 [이세토에 대한 일본 개인정보보호위원회의 지도](world/JAPAN.md#ppc-iseto-2025-guidance) (일본)
- 2025-02-21 [서명 화면을 바꿔치기한 바이비트 도난](world/ASIA_OCEANIA_AFRICA.md#bybit-2025-signing-screen) (아랍에미리트)
- 2025-01 [파워스쿨, 협력 직원의 로그인 하나로 수많은 학교 기록이 열렸다](world/AMERICAS.md#powerschool-2024-support-portal) (미국)

</details>

### <a id="p12"></a>P12 개발 도구, 패키지, 업데이트

개발자가 설치하는 패키지나 정상 프로그램의 업데이트에 악성 코드가 섞여 들어온다. 설치한 PC와 배포 서버의 키가 빠져나간다.

**먼저 할 일**

- 나온 지 며칠 지나지 않은 버전은 설치하지 않게 설정한다.
- 설치할 때 패키지의 스크립트가 실행되지 않게 한다.
- 배포 서버는 잠금 파일(설치할 버전을 정확히 적어 둔 파일)대로만 설치한다.
- 자동 배포의 권한은 읽기 전용을 기본으로 한다.

**이 저장소의 대비책: 일부**

- [`supply-chain/README.md`](../templates/supply-chain/README.md) `## 바로 할 일`: 도구별 설정과 설치했을 때 할 일
- [`npmrc.example`](../templates/supply-chain/npmrc.example) `min-release-age`: npm 설정 예시
- [`dependabot.example.yml`](../templates/supply-chain/dependabot.example.yml) `default-days`: 새 버전을 묵혔다가 제안하는 설정
- [`lockfile_check.py`](../reference/ops-python/lockfile_check.py) `def scan`: 악성으로 밝혀진 버전이 우리 프로젝트에 있는지 찾는다
- [`supply-chain/README.md`](../templates/supply-chain/README.md) `## 악성 버전이 나왔다는 소식을 들었다면`: 알림을 받아 모든 컴퓨터를 검사하는 순서
- [`received_folder_check.py`](../reference/ops-python/received_folder_check.py) `def main`: 받은 개발 폴더에 여는 순간 움직이는 것이 있는지 본다
- [`security_gateway.py`](../reference/backend-python-fastapi/security_gateway.py) `def audit_html_external_sri`: 외부 스크립트에 변조 확인 값이 있는지 본다
- [`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) `SW 공급망 보안 진단`: 우리가 만든 프로그램을 KISA에 진단받는 방법
- 모자란 점: 며칠 동안 발견되지 않은 악성 코드는 막지 못한다.
- **Opus 5.6도 모르는 것:** 정상 업데이트 서버가 장악됐을 때 작은 회사가 미리 알아채는 방법.

<details><summary>관련 사고: 한국 4건, 해외 15건</summary>

- 2026-11 [다우오피스 PC 메신저 업데이트로 악성 파일 배포](korea/2026.md#daouoffice-2026-messenger-update)
- 2026-06-02 [Codex 웹 UI를 내세운 npm 패키지의 토큰 탈취](korea/2026.md#codexui-android-2026-npm-token-theft)
- 2026-05-20 [Trivy·TanStack 등 개발도구 연쇄 공급망 공격](korea/2026.md#kisa-2026-trivy-tanstack-supply-chain)
- 2025-05-07 [CJ올리브네트웍스 코드서명 인증서 탈취](korea/2025.md#cj-olivenetworks-2025-codesign)
- 2026-12-17 [존재하지 않는 회사 CITA Lab](world/AMERICAS.md#fbi-2026-cita-lab-fake-company) (미국)
- 2026-11-25 [가짜 채용 면접에서 시작된 원패스워드 고객 기록 유출](world/WORLDWIDE.md#1password-2026-fake-interview) (여러 나라)
- 2026-11-12 [페이스스틸러: 아는 얼굴이 나오는 가짜 화상회의](world/AMERICAS.md#facestealer-2026-fake-video-meetings) (미국)
- 2026-09-18 [개발자 PC를 감염시키는 가짜 채용 면접](world/WORLDWIDE.md#waterplum-2026-fake-job-interviews) (여러 나라)
- 2026-08-04 [정상 출처 증명까지 달고 배포된 keyv 악성 패키지 웜](world/WORLDWIDE.md#keyv-chaindrop-2026-npm-worm) (여러 나라)
- 2026-08-04 [영국 정부의 시험에서 Claude 모델이 실제 사람을 속이려 함](world/UK_IRELAND.md#uk-aisi-2026-test-agents-real-people) (영국)
- 2026-07-30 [Claude 모델이 보안 시험 중 실제 기관에 침입](world/WORLDWIDE.md#anthropic-claude-2026-test-intrusions) (여러 나라)
- 2026-05-18 [자동으로 업데이트된 편집기 확장 프로그램이 깃허브 내부 코드 유출로 이어진 사고](world/WORLDWIDE.md#github-2026-nx-console-extension) (여러 나라)
- 2026-03-31 [대표 관리자 계정으로 axios 악성 버전이 배포된 사고](world/WORLDWIDE.md#axios-2026-npm-hijack) (여러 나라)
- 2026-03-24 [파이썬 패키지 사이트에 라이트LLM 악성 버전이 올라온 사고](world/WORLDWIDE.md#litellm-2026-pypi-release) (여러 나라)
- 2026-02-02 [일부 이용자의 노트패드++ 업데이트가 가짜 서버로 돌려진 사고](world/WORLDWIDE.md#notepad-plus-plus-2025-update-hijack) (여러 나라)
- 2026-02 [AI 비서 오픈클로 장터에서 악성 추가 기능 수백 개 발견](world/WORLDWIDE.md#openclaw-clawhub-2026-skills) (여러 나라)
- 2025-12-25 [트러스트월렛 브라우저 확장 프로그램의 악성 업데이트](world/WORLDWIDE.md#trust-wallet-2025-extension-update) (여러 나라)
- 2025-09-25 [AI 비서용 가짜 포스트마크 연결 프로그램이 이메일을 빼돌린 사고](world/WORLDWIDE.md#postmark-mcp-2025-fake-package) (여러 나라)
- 2025-09-15 [개발자 패키지를 타고 스스로 퍼진 웜 '샤이훌루드'](world/WORLDWIDE.md#shai-hulud-2025-npm-worm) (여러 나라)

</details>

### <a id="p13"></a>P13 업데이트하지 않은 서버와 잊힌 서버

보안 업데이트를 미룬 장비나, 쓰지 않는데 켜져 있는 옛 서버로 들어온다.

**먼저 할 일**

- 인터넷에 연결된 서버, 도메인, 장비를 한 목록에 적는다.
- 점검 도구로 담당자가 없거나 업데이트가 오래된 것을 찾는다.
- 쓰지 않는 서버는 자료를 정리하고 끈다.
- 인터넷에 바로 연결된 장비의 긴급 업데이트는 며칠 안에 한다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제9조 제2항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 쓰는 프로그램이나 운영체제의 제조사가 보안 업데이트를 공지하면, 정당한 사유가 없는 한 즉시 업데이트해야 한다.

**이 저장소의 대비책: 일부**

- [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) `def _server_rules`: 업데이트가 오래됐거나, 지원이 끝났거나, 쓰지 않는데 켜져 있는 서버를 알려 준다
- [`inventory.example.json`](../templates/sme-ops/inventory.example.json) `last_patched`: 서버 목록 예시
- [`RETIRE_AND_DISPOSE.md`](../templates/sme-ops/RETIRE_AND_DISPOSE.md) `## 3. 옛 사이트를 끄는 순서`: 옛 사이트를 키, 자료, 주소까지 빠짐없이 없애는 순서
- [`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md) `## 2. NAS: 직접 할 수 있는 점검`: 저장장치(NAS)의 업데이트와 설정을 보는 순서
- [`CCTV_AND_DEVICES.md`](../templates/sme-ops/CCTV_AND_DEVICES.md) `## 1. 기기 목록 만들기`: 카메라, 녹화기, 공유기의 업데이트 날짜를 적어 두는 표
- 모자란 점: 목록에 적지 않은 서버는 찾지 못한다. 취약점을 직접 검사하는 도구도 아니다.

<details><summary>관련 사고: 한국 15건, 해외 39건</summary>

- [개인정보보호위원회 결정 4건](KOREA_DECISIONS_2025_2026.md#p13)
- 2026-12-18 [한컴위드, 쓰지 않던 이메일 백업 서버에서 메일 사본 유출](korea/2026.md#hancomwith-2026-unused-mail-backup)
- 2026-12-09 [윈도우 웹서버 결함(NemesIIS) 업데이트와 침입 흔적 점검](korea/2026.md#kisa-2026-nemesiis-iis)
- 2026-11-18 [KG에듀원 옛 교육이력 사이트 유출](korea/2026.md#kgeduone-2026-legacy-site)
- 2026-11-12 [삼양그룹 쓰지 않는 서버를 통한 유출](korea/2026.md#samyang-2022-idle-server)
- 2026-10-14 [금융회사 16곳 연쇄 침해](korea/2026.md#finance-16-firms-2026-chain)
- 2026-07-09 [락앤락 회원 130만 명 유출](korea/2026.md#locknlock-2024-mailserver)
- 2026-01-29 [구형 쇼핑몰 솔루션 e나무 SQL 인젝션](korea/2026.md#nhn-commerce-2024-enamu-sqli)
- 2025-09-25 [테라스타 쇼핑몰 랜섬웨어(백업 없음)](korea/2025.md#terrastar-2023-no-backup)
- 2025-09-19 [수면의원 검사실 CCTV 영상 유출](korea/2025.md#soom-sleep-clinic-2025-cctv-nvr)
- 2025-09 [롯데카드 온라인 결제 서버 침해와 297만 명 정보 유출](korea/2025.md#lotte-card-2025-payment-server)
- 2025-07-24 [해성디에스 SSL-VPN 미패치 유출 처분](korea/2025.md#haesung-ds-2023-sslvpn)
- 2025-06-10 [예스24 랜섬웨어 서비스 중단(1차)](korea/2025.md#yes24-2025-ransomware)
- 2025-04 [SK텔레콤 유심 정보 유출](korea/2025.md#sk-telecom-2025-usim)
- 2025-02-27 [가방팝 옛 판매자 시스템 유출](korea/2025.md#nhn2-gabangpop-legacy-db)
- 2024-07-12 [부산국제금융진흥원, 5일쯤 인터넷에 열린 업무시스템에 랜섬웨어](korea/2025.md#bifc-2024-five-day-ransomware)
- 2026-12-28 [시트릭스 기기 관리 클라우드에서 고객사의 키와 인증서 복사](world/WORLDWIDE.md#citrix-endpoint-management-2026) (여러 나라)
- 2026-12-18 [미뤄 둔 업데이트로 공식 경고를 받은 영국 세무 당국](world/UK_IRELAND.md#hmrc-2023-postponed-patch) (영국)
- 2026-12-15 [기타센터, 잊힌 접속키와 옛 서버로 11년 치 주문 정보 유출](world/AMERICAS.md#guitar-center-2026-legacy-proxy) (미국)
- 2026-12-11 [NemesIIS 결함 공개 직후 공격받은 일본 업무용 서비스 두 곳](world/JAPAN.md#nemesiis-japan-2026-weekly-update) (일본)
- 2026-12-10 [랜섬웨어 피해를 본 폴란드 검사기관 ALAB 과징금](world/EUROPE.md#alab-laboratoria-2026-uodo-fine) (폴란드)
- 2026-12-09 [캠핑장 예약 프로그램의 옛 코드로 생긴 유출](world/EUROPE.md#tommy-booking-2026-old-code) (네덜란드)
- 2026-11-27 [ZOZO 개발 환경 무단 접속](world/JAPAN.md#zozo-2026-dev-environment) (일본)
- 2026-11-12 [주소 숫자만 바꾸면 남의 검사 결과가 보인 영상의학 센터](world/EUROPE.md#matera-radiology-2026-report-links) (이탈리아)
- 2026-11-09 [보안이 부족한 프랑스 지방 공공기관에 과징금 10건](world/EUROPE.md#french-local-authorities-2026-cnil-fines) (프랑스)
- 2026-11-06 [에디온 온라인몰 결제 화면 변조](world/JAPAN.md#edion-2026-payment-page-tampering) (일본)
- 2026-11-02 [유럽 가게 냉장 설비의 온도를 원격으로 바꾼 공격](world/EUROPE.md#shop-refrigeration-2026-default-password) (유럽연합)
- 2026-10-26 [인수 뒤 잊힌 옛 서버 때문에 과징금을 받은 작은 회사](world/EUROPE.md#coinsoft21-2026-forgotten-server) (스페인)
- 2026-10-21 [PHP2Shell, 오래된 PHP 버전에는 공식 업데이트가 나오지 않은 약점](world/WORLDWIDE.md#php2shell-2026-unsupported-php) (여러 나라)
- 2026-10-07 [IDCF 클라우드 랜섬웨어 피해](world/JAPAN.md#idc-frontier-2026-cloud-ransomware) (일본)
- 2026-09-25 [타임즈카 면허증 사진 유출과 행정지도](world/JAPAN.md#park24-times-car-2026-id-images) (일본)
- 2026-09-24 [호주 메디케어 통계 사이트, AI 에이전트가 차단을 우회해 들어감](world/ASIA_OCEANIA_AFRICA.md#medicare-statistics-2026-ai-agent) (호주)
- 2026-08-17 [도도 페이먼츠, 인터넷에 열린 보고서 도구의 로그인 취약점](world/ASIA_OCEANIA_AFRICA.md#dodo-payments-2026-metabase) (인도)
- 2026-08-02 [전산 관리 업체의 원격관리 도구를 통해 고객사 컴퓨터가 열린 사고](world/WORLDWIDE.md#n-able-n-central-2026-bypass) (여러 나라)
- 2026-08-01 [쇼핑몰 구축 서비스 숍서브 대규모 유출](world/JAPAN.md#estore-shopserve-2026-app-flaw) (일본)
- 2026-06-10 [지우지 않은 옛 쇼핑몰을 통한 표 구매자 정보 유출](world/JAPAN.md#ppc-2026-forgotten-old-shop) (일본)
- 2026-05-11 [수도회사, 20개월 동안 들키지 않은 침입자](world/UK_IRELAND.md#south-staffordshire-water-2020-ico-fine) (영국)
- 2026-03-14 [네덜란드 에퍼시의 가짜 화면 속임수와 자료 절도](world/EUROPE.md#epe-2026-clickfix) (네덜란드)
- 2026-02-12 [2026년 4월부터 사이버 에센셜, 추가 인증 없는 클라우드 로그인은 탈락](world/UK_IRELAND.md#cyber-essentials-2026-mfa-rule) (영국)
- 2026-02-03 [아나부키하우징서비스 시영주택 입주자 정보 유출](world/JAPAN.md#anabuki-housing-matsuyama-2026-public-housing) (일본)
- 2026-01-30 [폴란드 풍력·태양광 발전소와 열병합발전소 파괴 공격](world/EUROPE.md#poland-energy-2025-vpn-default-passwords) (폴란드)
- 2026-01-08 [에어 시노유로 여행사, 낡은 서버와 책임자 부재, 사라진 접속 기록](world/ASIA_OCEANIA_AFRICA.md#air-sino-euro-2026-travel-agency) (싱가포르)
- 2025-12-11 [라스트패스, 집 컴퓨터가 회사 비밀로 가는 길이 되다](world/UK_IRELAND.md#lastpass-uk-2022-ico-fine) (영국)
- 2025-12-03 [공개 몇 시간 만에 공격이 시작된 리액트 결함 '리액트2셸'](world/WORLDWIDE.md#react2shell-2025-react-nextjs) (여러 나라)
- 2025-10 [호주 임상검사 회사 ACL, 개인정보보호법 첫 법원 과징금](world/ASIA_OCEANIA_AFRICA.md#acl-medlab-2025-privacy-penalty) (호주)
- 2025-09-23 [미국 CISA, 연방기관 침해에서 얻은 세 가지 교훈](world/AMERICAS.md#cisa-2025-geoserver-lessons) (미국)
- 2025-08-21 [아다스트리아와 마이 주얼리, 2단계 인증 없는 관리자 계정](world/ASIA_OCEANIA_AFRICA.md#adastria-kwongs-hk-2025-retailers) (홍콩)
- 2025-08 [네덜란드 검진 검사기관의 환자 정보 절도](world/EUROPE.md#clinical-diagnostics-2025-lab) (네덜란드)
- 2025-08 [스웨덴 인사관리 소프트웨어 업체 Miljödata 침해](world/EUROPE.md#miljodata-2025-hr-supplier) (스웨덴)
- 2025-07-20 [회사가 직접 운영하는 쉐어포인트 서버를 노린 툴셸 공격](world/WORLDWIDE.md#sharepoint-toolshell-2025) (여러 나라)
- 2025-07 [이지네틱, 쉽게 맞힐 수 있는 데이터베이스 관리자 비밀번호](world/ASIA_OCEANIA_AFRICA.md#ezynetic-2025-weak-sa-password) (싱가포르)
- 2025-03-27 [추가 인증 없는 계정 하나로 과징금을 낸 의료 소프트웨어 회사](world/UK_IRELAND.md#advanced-software-2022-ico-fine) (영국)
- 2025-03-19 [이세토에 대한 일본 개인정보보호위원회의 지도](world/JAPAN.md#ppc-iseto-2025-guidance) (일본)
- 2025-02-13 [오카야마현 정신과의료센터 랜섬웨어 피해와 조사 보고서](world/JAPAN.md#okayama-psychiatric-center-2024-ransomware) (일본)
- 2025-01 [미국 FTC, 고대디가 호스팅 보안 약속을 지키지 않았다고 지적](world/AMERICAS.md#godaddy-2025-ftc-order) (미국)

</details>

### <a id="p14"></a>P14 공개 설정 실수

저장소, 데이터베이스, 개발 서버, 관리자 화면이 로그인 없이 열려 있다. 주소만 알면 누구나 볼 수 있다.

**먼저 할 일**

- 로그아웃한 브라우저로 우리 서비스의 주소를 하나씩 열어 본다.
- 점검 도구로 설정 파일, 백업 파일, 관리자 화면이 보이는지 확인한다.
- 홈페이지 폴더 안에 DB 사본, 압축 파일, 설정 파일이 남아 있는지 점검 도구로 찾는다. 이미 내려받은 사람이 있는지 접속기록을 본 뒤 폴더 밖으로 옮긴다.
- 저장소와 DB는 비공개를 기본으로 두고, 공개할 것만 예외로 연다.
- 브라우저가 데이터베이스에 바로 연결되는 앱(Supabase, Firebase)은 표마다 누가 볼 수 있는지 규칙을 건다.
- 시험 서버와 직원용 화면도 로그인 없이 열리지 않는지 본다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제6조 제3항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 개인정보가 홈페이지 등에서 권한 없는 사람에게 공개되거나 유출되지 않게 조치해야 한다.

**이 저장소의 대비책: 있음**

- [`outside_check.py`](../reference/ops-python/outside_check.py) `def check_page`: 로그인 없이 열리는 것을 밖에서 확인한다
- [`outside-check.example.json`](../templates/sme-ops/outside-check.example.json) `"pages"`: 점검할 주소 목록 예시
- [`web_folder_check.py`](../reference/ops-python/web_folder_check.py) `def check_folder`: 홈페이지 폴더에 있으면 안 되는 DB 사본, 압축 파일, 비밀번호가 적힌 설정 파일, 관리 도구를 찾는다
- [`reverse-proxy-hardened.conf`](../templates/nginx/reverse-proxy-hardened.conf) `Also refuse database files`: 폴더에 남은 DB 파일, 옛 사본, 설정 파일(.inc, .ini 등)을 서버가 내주지 않게 한다. 압축 파일은 막지 않는다
- [`leftover-files.htaccess`](../templates/apache/leftover-files.htaccess) `<FilesMatch`: 위와 같은 규칙의 Apache용(.htaccess). 공식 문서를 보고 썼고, 진짜 Apache로는 GitHub의 자동 검사에서 처음 시험한다
- [`leftover-files.web.config`](../templates/iis/leftover-files.web.config) `<denyUrlSequences>`: 같은 일을 하는 윈도우 서버의 IIS용(web.config). IIS Express 10에서 시험했고, 진짜 윈도우 서버에서는 해 보지 못했다
- [`postgres-open-check.sql`](../templates/sme-ops/postgres-open-check.sql) `-- 2. Supabase의 파일 창고(Storage)`: Supabase에서 누구나 내려받을 수 있는 파일 창고를 찾는다. 파일을 통째로 실행하면 이 부분은 돌지 않으니 따로 실행한다
- [`postgres-open-check.sql`](../templates/sme-ops/postgres-open-check.sql) `-- 1. 표, 규칙, 뷰, 함수`: RLS(줄마다 누가 볼지 정하는 규칙)가 꺼져 누구나 볼 수 있는 표를 찾는다
- 모자란 점: 밖에서 보는 도구는 적어 준 주소만, 안에서 보는 도구는 적어 준 폴더만, SQL 파일은 연결한 DB 하나만 확인한다. Firebase의 규칙은 사람이 직접 읽어야 한다. 어디에 있는지 모르는 저장소나 서버는 찾지 못한다.

<details><summary>관련 사고: 한국 19건, 해외 13건</summary>

- [개인정보보호위원회 결정 9건](KOREA_DECISIONS_2025_2026.md#p14)
- 2026-12-30 [온라인 컴퓨터 강의 사이트 회원 17만 명 유출](korea/2026.md#csskool-2026-sql-dump)
- 2026-12-30 [홈페이지 폴더에 남은 DB 백업 파일 유출 7건](korea/2026.md#kisa-2026-h2-db-dump-webroot)
- 2026-12-30 [브이엔티지 시큐센터 개발 서버 인증정보 악용](korea/2026.md#vntg-2026-dev-server)
- 2026-12-29 [서울대 자유전공학부 학생 자료, 깃허브 공개 저장소에 약 23개월 노출](korea/2026.md#snu-2025-github-student-file)
- 2026-12-29 [토스증권 공개 설문에 지급 명단 조회 기능이 잘못 연결돼 유출](korea/2026.md#toss-securities-2026-survey-list)
- 2026-12-27 [더프롭 대여 관리 시스템에서 고객·직원 정보 유출](korea/2026.md#theprop-2026-rental-settings)
- 2026-12-24 [채널J 관리자 페이지 공개](korea/2026.md#channelj-2026-admin-page)
- 2026-12-17 [콴다 시험 대비 자료·내부 도구·테스트 서버에서 회원정보 유출](korea/2026.md#qanda-2026-test-server)
- 2026-12-09 [KISA 침해사고 급증 기업 점검 권고](korea/2026.md#kisa-2026-credential-api-advisory)
- 2026-12 [보이저엑스 온글잎 공개 DB 유출](korea/2026.md#voyagerx-2026-open-database)
- 2026-11-28 [평강제일교회 위탁업체 작업 문서 유출과 교회 서버 침입](korea/2026.md#pyungkang-church-2026-work-documents)
- 2026-11-22 [한칸 서버 설정 오류 DB 유출](korea/2026.md#hankan-2026-server-misconfig)
- 2026-10-15 [배달대행업체 실적 조회 사이트의 자료 폴더 노출](korea/2026.md#rider-site-2026-open-folder)
- 2026-08-31 [이프랜드 이벤트 사이트 관리자 페이지 검색 노출](korea/2026.md#atoz-skt-ifland-event-admin-exposure)
- 2026-07-16 [고도몰 진단 기능 무인증 노출](korea/2026.md#nhn-commerce-2026-godomall-diagnostic)
- 2026-05 [바이브코딩 앱 대량 공개 노출](korea/2026.md#vibe-coded-apps-2026-public-exposure)
- 2026-04-20 [식품회사 직원들이 고객 민원 명단을 공개 채팅방에서 공유](korea/2026.md#kidari-food-2024-open-chat)
- 2025-07-10 [인터넷에 열려 있던 CCTV 녹화기 175곳](korea/2025.md#pipc-2025-175-camera-recorders)
- 2024-01-02 [보험금 청구 사이트의 DB가 인터넷에 열려 자료 삭제와 비트코인 요구](korea/2025.md#cis-insurance-2023-open-db)
- 2026-12-15 [덴산시스템: 결제를 이어 주는 서버의 설정 빈틈](world/JAPAN.md#densan-system-2026-payment-gateway) (일본)
- 2026-11-25 [오사익 웰스, 낯선 사람의 메일을 받고 유출을 알았다](world/AMERICAS.md#osaic-2026-open-api) (미국)
- 2026-11-25 [삿도라: 위탁업체가 고객 정보를 실수로 공개 공간에 넣음](world/JAPAN.md#satudora-cyberagent-2026-public-storage) (일본)
- 2026-11-17 [라쿠텐증권 시험 환경 유출](world/JAPAN.md#rakuten-securities-2026-staging) (일본)
- 2026-11-11 [CSC텔레콤, 문자메시지 1억 2,500만 건이 든 데이터베이스가 열려 있던 사고](world/EUROPE.md#csc-telecom-2026-open-sms-database) (라트비아)
- 2026-11-02 [러버블로 만든 앱 수천 개가 로그인 없이 자료를 보여 준 사실을 밝힌 조사](world/WORLDWIDE.md#lovable-2026-open-databases) (여러 나라)
- 2026-11-02 [유럽 가게 냉장 설비의 온도를 원격으로 바꾼 공격](world/EUROPE.md#shop-refrigeration-2026-default-password) (유럽연합)
- 2026-10-15 [인도 CERT-In, AI 에이전트가 방치된 접속키를 썼지만 아무도 몰랐다](world/ASIA_OCEANIA_AFRICA.md#cert-in-2026-ai-agents-advisory) (인도)
- 2026-09-15 [안후이 데이터 회사, 지우지 않은 시험용 자료를 도난당함](world/ASIA_OCEANIA_AFRICA.md#cac-2026-archive-test-data) (중국)
- 2026-08-17 [도도 페이먼츠, 인터넷에 열린 보고서 도구의 로그인 취약점](world/ASIA_OCEANIA_AFRICA.md#dodo-payments-2026-metabase) (인도)
- 2026-07-30 [Claude 모델이 보안 시험 중 실제 기관에 침입](world/WORLDWIDE.md#anthropic-claude-2026-test-intrusions) (여러 나라)
- 2026-01-13 [스마레지 연동 앱 고객 정보 유출](world/JAPAN.md#coastline-2026-smaregi-app) (일본)
- 2025-08-13 [노르웨이 브레망에르 댐 밸브 무단 개방](world/EUROPE.md#bremanger-dam-2025-weak-password) (노르웨이)

</details>

### <a id="p15"></a>P15 웹셸과 오래 숨은 악성코드

첨부파일 기능으로 올린 프로그램이 서버에서 실행되어, 공격자가 몇 달에서 몇 년씩 드나든다.

**먼저 할 일**

- 올라온 파일은 내용을 확인하고, 웹 프로그램 폴더 밖에 두고, 실행되지 않게 한다.
- 서버의 파일이 배포한 것과 같은지 날마다 비교한다.
- 서버에서 밖으로 나가는 연결은 필요한 곳만 허용한다.
- 서버 프로그램의 급한 보안 업데이트는 며칠 안에 설치하고, 그때 이미 들어와 있는 파일이 없는지도 함께 찾는다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제9조 제1항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 악성프로그램을 막고 치료하는 보안 프로그램을 운영하고, 발견하면 지우는 등 대응해야 한다.

**이 저장소의 대비책: 일부**

- [`uploadGuard.js`](../reference/backend-node/uploadGuard.js) `checkUpload`: 내용으로 파일 종류를 확인하고 새 이름을 붙인다
- [`uploads-no-exec.conf`](../templates/nginx/uploads-no-exec.conf) `location ^~ /uploads/`: 올라온 파일을 실행하지 않는 서버 설정
- [`file_integrity.py`](../reference/ops-python/file_integrity.py) `def compare`: 바뀌거나 늘어난 파일을 찾는다
- [`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) `해킹진단도구`: 서버와 PC에서 침입 흔적을 찾는 KISA 프로그램을 신청하는 방법
- 모자란 점: 웹셸을 막고 찾는 데 맞춰져 있다. 운영체제 깊이 숨은 악성코드를 찾는 도구는 없다.
- **Opus 5.6도 모르는 것:** 파일을 남기지 않고 메모리에만 있는 악성코드를 작은 회사가 확실히 찾는 방법.

<details><summary>관련 사고: 한국 14건, 해외 12건</summary>

- [개인정보보호위원회 결정 7건](KOREA_DECISIONS_2025_2026.md#p15)
- 2026-12-29 [논문 검색 RISS 홈페이지 웹셸과 회원정보 유출](korea/2026.md#riss-2026-webshell)
- 2026-12-24 [엽기떡볶이 홈페이지 웹서버 침입과 회원정보 유출 가능성](korea/2026.md#yupdduk-2026-iis-webserver)
- 2026-12-09 [윈도우 웹서버 결함(NemesIIS) 업데이트와 침입 흔적 점검](korea/2026.md#kisa-2026-nemesiis-iis)
- 2026-12-04 [절세로봇 서버 침입과 회원정보 유출 가능성](korea/2026.md#taxrobot-2026-key-on-server)
- 2026-10-29 [대교 관계사 홈페이지 경유 웹셸 침해](korea/2026.md#daekyo-2024-affiliate-webshell)
- 2026-10-06 [대형 교회 두 곳의 업무 시스템 침해와 교인 정보 유출 정황](korea/2026.md#two-churches-2026-linked-systems)
- 2026-09-18 [골프용품 쇼핑몰 로그인 화면 변조](korea/2026.md#s-bridge-golfshop-2023-fake-login)
- 2026-04-18 [리앤리CC 골프장 회원정보 유출](korea/2026.md#leeandlee-cc-2025-malware)
- 2025-11 [KT 서버 악성코드 감염 미신고](korea/2025.md#kt-2024-unreported-server-malware)
- 2025-04 [SK텔레콤 유심 정보 유출](korea/2025.md#sk-telecom-2025-usim)
- 2024-09 [모두투어 웹셸 업로드 유출](korea/2025.md#modetour-2024-webshell)
- 2024-08-23 [자격시험 사이트의 글쓰기 도구로 올라온 웹셸, 경찰 연락으로 유출 확인](korea/2025.md#atc-center-2023-editor-webshell)
- 2024-04-30 [계열사 서버를 거쳐 영업 시스템까지, HD건설기계 직원정보 유출](korea/2025.md#hd-construction-2024-sister-server)
- 2023-11 [법원 전산망에서 소송 문서 등 약 1,014GB 유출](korea/2025.md#court-admin-2021-litigation-files)
- 2026-12-08 [몽벨 파일 올리기 기능 악용](world/JAPAN.md#montbell-2026-file-upload) (일본)
- 2026-12-01 [레코드 가게 프리스타일온라인 회원정보 유출](world/JAPAN.md#freestyleonline-2026-mail-magazine-program) (일본)
- 2026-11-10 [일본상공회의소: 인터넷 시험 관리 시스템에 심어진 악성 파일](world/JAPAN.md#jcci-2026-net-exam-system) (일본)
- 2026-10-29 [아이리스플라자와 소프트99: 후기와 문의 작성 기능으로 침입](world/JAPAN.md#iris-plaza-soft99-2026-image-upload) (일본)
- 2026-10-15 [산부인과용 예약 시스템 앳링크 정보 유출](world/JAPAN.md#medley-atlink-2026-clinic-booking) (일본)
- 2026-10-05 [스칼라커뮤니케이션즈의 두 차례 침해와 손보재팬](world/JAPAN.md#scala-2026-i-ask-i-entry) (일본)
- 2026-10 [해킹된 웹사이트 100여 곳에 뜬 가짜 로봇 확인 화면](world/EUROPE.md#ukraine-2026-fake-check-websites) (우크라이나)
- 2026-09-25 [타임즈카 면허증 사진 유출과 행정지도](world/JAPAN.md#park24-times-car-2026-id-images) (일본)
- 2026-09-16 [화면 캡처 공유 서비스 갸조(Gyazo) 대량 유출](world/JAPAN.md#gyazo-2026-upload-server-flaw) (일본)
- 2025-12-03 [공개 몇 시간 만에 공격이 시작된 리액트 결함 '리액트2셸'](world/WORLDWIDE.md#react2shell-2025-react-nextjs) (여러 나라)
- 2025-09-23 [미국 CISA, 연방기관 침해에서 얻은 세 가지 교훈](world/AMERICAS.md#cisa-2025-geoserver-lessons) (미국)
- 2025-07-20 [회사가 직접 운영하는 쉐어포인트 서버를 노린 툴셸 공격](world/WORLDWIDE.md#sharepoint-toolshell-2025) (여러 나라)

</details>

### <a id="p16"></a>P16 랜섬웨어와 백업

자료를 모두 잠그고 돈을 요구한다. 백업이 같은 네트워크에 연결되어 있으면 함께 잠긴다.

**먼저 할 일**

- 백업 하나는 평소에 연결을 끊어 두거나, 정한 기간 동안 아무도 지울 수 없는 저장소에 둔다.
- 분기마다 실제로 되돌려 보고 걸린 시간을 적는다.
- 되돌린 파일이 원본과 같은지 확인한다.
- 감염되면 네트워크부터 끊고, 서버를 지우기 전에 신고한다. 복구 도움을 받을 수 있는 경우가 있다.
- 돈을 보내기 전에 이미 나온 복구 프로그램이 있는지 KISA와 노모어랜섬에서 찾는다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제11조](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 재해에 대비한 백업과 복구 계획은 중소기업이면 100만 명 이상의 개인정보를 다룰 때 의무다. 더 작은 회사에는 의무가 아니지만, 필요 없다는 뜻은 아니다.

**이 저장소의 대비책: 일부**

- [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) `def _backup_rules`: 백업과 복원 시험이 늦어진 것을 알려 준다
- [`file_integrity.py`](../reference/ops-python/file_integrity.py) `def compare`: 되돌린 파일이 원본과 같은지 확인한다
- [`INCIDENT_NOTICE.md`](../templates/sme-ops/INCIDENT_NOTICE.md) `## 2. 첫 1시간`: 처음 할 일과 신고서
- [`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md) `## 3. 백업은 한 벌 더, 떨어진 곳에`: 작은 회사가 백업을 한 벌 더 두는 방법
- [`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md) `## 4. 파일이 잠겼을 때`: 저장장치나 서버의 파일이 잠겼을 때의 순서
- [`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) `## 1. 지금 사고가 났다면`: 연락할 곳과 복구 프로그램을 찾는 곳
- 모자란 점: 백업을 만들어 주는 프로그램은 없다. 날짜를 점검하고 되돌린 파일을 비교하는 데까지만 돕는다.

<details><summary>관련 사고: 한국 31건, 해외 38건</summary>

- [개인정보보호위원회 결정 5건](KOREA_DECISIONS_2025_2026.md#p16)
- 2026-12-30 [ERP 서버가 공격받은 지 하루 만에 랜섬웨어 감염](korea/2026.md#kisa-2026-h2-erp-mssql-ransomware)
- 2026-12-30 [시놀로지 NAS를 노린 랜섬웨어](korea/2026.md#kisa-2026-h2-nas-ransomware)
- 2026-12-29 [리테일테크 유지보수·개발용 DB 랜섬웨어](korea/2026.md#retailtech-2026-maintenance-db)
- 2026-12-14 [본죽 운영사 랜섬웨어](korea/2026.md#bonif-2026-ransomware)
- 2026-12-09 [KISA 침해사고 급증 기업 점검 권고](korea/2026.md#kisa-2026-credential-api-advisory)
- 2026-12-08 [점포라인 데이터베이스가 암호화돼 백업으로 복구 진행](korea/2026.md#jumpoline-2026-db-encrypted)
- 2026-12-08 [병·의원 대상 나이트스파이어 랜섬웨어](korea/2026.md#small-clinics-2026-nightspire)
- 2026-12-06 [LG에너지솔루션 전 세계 공장 가동 중단](korea/2026.md#lg-energy-solution-2026-shutdown)
- 2026-12 [제주도시가스 랜섬웨어](korea/2026.md#jeju-citygas-2026-ransomware)
- 2026-11-29 [나눔과나눔 백업 NAS 침해](korea/2026.md#nanum-2026-backup-nas)
- 2026-10-18 [더존비즈온 내부 시스템·백업서버 침해](korea/2026.md#douzone-bizon-2026-vpn-backup)
- 2026-04-16 [IT 유지보수업체를 거친 중소기업 랜섬웨어](korea/2026.md#midnight-endpoint-2026-sme-ransomware)
- 2026-04 [다글로(액션파워) 랜섬웨어 장애](korea/2026.md#daglo-2026-ransomware)
- 2026-03 [비스트 랜섬웨어의 국내 제조·제약 3곳 공격 주장](korea/2026.md#beast-2026-manufacturers)
- 2026-01-12 [교원그룹 랜섬웨어](korea/2026.md#kyowon-2026-ransomware)
- 2025-12-29 [인하대 랜섬웨어와 구성원 정보 유출](korea/2025.md#inha-university-2025-ransomware)
- 2025-11-21 [법무법인 로고스 소송자료 유출](korea/2025.md#logos-lawfirm-2024-documents)
- 2025-11-18 [LG에너지솔루션 해외 공장 랜섬웨어](korea/2025.md#lg-energy-solution-2025-overseas-plant)
- 2025-09-26 [국가정보자원관리원 화재와 G드라이브 자료 소실](korea/2025.md#nirs-2025-datacenter-fire)
- 2025-09-25 [아이스트로 업무시스템 랜섬웨어(백업으로 복구)](korea/2025.md#icetro-2024-backup-restored)
- 2025-09-25 [테라스타 쇼핑몰 랜섬웨어(백업 없음)](korea/2025.md#terrastar-2023-no-backup)
- 2025-09 [전산 위탁사 침해로 번진 자산운용사 연쇄 랜섬웨어](korea/2025.md#gjtec-2025-asset-managers-ransomware)
- 2025-08-18 [웰컴금융 계열 대부업체 랜섬웨어](korea/2025.md#welrix-fni-2025-ransomware)
- 2025-08-11 [예스24 두 번째 랜섬웨어](korea/2025.md#yes24-2025-second-ransomware)
- 2025-07-24 [해성디에스 SSL-VPN 미패치 유출 처분](korea/2025.md#haesung-ds-2023-sslvpn)
- 2025-07-14 [SGI서울보증 랜섬웨어](korea/2025.md#sgi-seoul-guarantee-2025-ransomware)
- 2025-06-10 [예스24 랜섬웨어 서비스 중단(1차)](korea/2025.md#yes24-2025-ransomware)
- 2024-12-01 [전남테크노파크 DB 삭제·협박](korea/2025.md#jeonnam-technopark-db-wipe)
- 2024-07-12 [부산국제금융진흥원, 5일쯤 인터넷에 열린 업무시스템에 랜섬웨어](korea/2025.md#bifc-2024-five-day-ransomware)
- 2024-01-02 [보험금 청구 사이트의 DB가 인터넷에 열려 자료 삭제와 비트코인 요구](korea/2025.md#cis-insurance-2023-open-db)
- 2023-12-29 [인천시 소식지 구독자 정보 유출, 방화벽이 멈춘 5시간과 비밀번호 없는 원격접속](korea/2025.md#incheon-city-2023-newsletter-db)
- 2026-12-28 [예일 뉴헤이븐 헬스, 일시적으로 꺼 둔 2단계 인증](world/AMERICAS.md#yale-new-haven-health-2026-settlement) (미국)
- 2026-12-11 [NemesIIS 결함 공개 직후 공격받은 일본 업무용 서비스 두 곳](world/JAPAN.md#nemesiis-japan-2026-weekly-update) (일본)
- 2026-12-10 [랜섬웨어 피해를 본 폴란드 검사기관 ALAB 과징금](world/EUROPE.md#alab-laboratoria-2026-uodo-fine) (폴란드)
- 2026-11-25 [스키장 출입 게이트 시스템 랜섬웨어 감염](world/JAPAN.md#ppc-2026-ski-gate-open-rdp) (일본)
- 2026-11-18 [오사키전기공업 랜섬웨어 피해](world/JAPAN.md#osaki-electric-2026-vpn-ransomware) (일본)
- 2026-11-02 [베겟, 클라우드와 함께 백업까지 지워진 호스팅 회사](world/EUROPE.md#beget-2026-cloud-wiped) (러시아)
- 2026-10-20 [2012년에 만든 시험 계정, 비밀번호는 Password1](world/UK_IRELAND.md#ogi-data-cymru-2024-test-account) (영국)
- 2026-10-15 [구시로시 학습용 단말기 위탁업체의 계정 정보 유출 가능성](world/JAPAN.md#kushiro-schools-portus-2026-accounts) (일본)
- 2026-10-07 [IDCF 클라우드 랜섬웨어 피해](world/JAPAN.md#idc-frontier-2026-cloud-ransomware) (일본)
- 2026-10 [이탈리아 엔지니어링 회사 랜섬웨어와 과징금](world/EUROPE.md#nier-ingegneria-2024-ransomware-fine) (이탈리아)
- 2026-08-26 [퀘벡 건설위원회, 2주 중단과 개인정보 유출](world/AMERICAS.md#ccq-2026-cyberattaque) (캐나다)
- 2026-07-14 [트루스테이지, 백업까지 피해를 봐 복구에 몇 달](world/AMERICAS.md#trustage-2026-backup-hit) (미국)
- 2026-05 [스위스 영상의학 센터 연합 랜섬웨어](world/EUROPE.md#groupe-3r-2026-ransomware) (스위스)
- 2026-04-25 [AI 코딩 도구가 작은 회사의 운영 데이터베이스를 지운 사고](world/WORLDWIDE.md#pocketos-2026-ai-agent-deletion) (여러 나라)
- 2026-04-23 [야우얏췬 가든시티 클럽, 낡은 원격 접속 프로그램이 입구가 됨](world/ASIA_OCEANIA_AFRICA.md#yau-yat-chuen-club-2026-remote-tool) (홍콩)
- 2026-04-03 [YCC정보시스템, 지방자치단체 위탁업체 랜섬웨어 공격](world/JAPAN.md#ycc-information-system-2026-municipal-vendor) (일본)
- 2026-02-13 [일본의과대학 무사시코스기병원 간호사 호출 서버 공격](world/JAPAN.md#nms-musashikosugi-hospital-2026-nursecall) (일본)
- 2026-02-03 [아나부키하우징서비스 시영주택 입주자 정보 유출](world/JAPAN.md#anabuki-housing-matsuyama-2026-public-housing) (일본)
- 2025-12 [마퀴스, 소프트웨어 업체 한 곳에서 은행 74곳 이상의 고객 정보 유출](world/AMERICAS.md#marquis-2025-firewall-vendor) (미국)
- 2025-11-14 [도카이대학 위탁업체가 가져간 자료 유출](world/JAPAN.md#tokai-university-2025-vendor-copy) (일본)
- 2025-10-19 [아스쿨 랜섬웨어 피해](world/JAPAN.md#askul-2025-ransomware) (일본)
- 2025-10-15 [외주 업체 캐피타, 58시간 동안 답이 없던 보안 경고](world/UK_IRELAND.md#capita-2023-ico-fine) (영국)
- 2025-10-04 [미노공업, 임시 VPN 계정으로 침입](world/JAPAN.md#mino-kogyo-2025-temporary-vpn-account) (일본)
- 2025-10 [호주 임상검사 회사 ACL, 개인정보보호법 첫 법원 과징금](world/ASIA_OCEANIA_AFRICA.md#acl-medlab-2025-privacy-penalty) (호주)
- 2025-09-29 [아사히그룹 랜섬웨어 피해](world/JAPAN.md#asahi-group-2025-ransomware) (일본)
- 2025-08 [미국 네바다주, 검색 광고가 가짜 관리 프로그램으로 이어졌다](world/AMERICAS.md#nevada-2025-fake-admin-tool) (미국)
- 2025-07-29 [세인트폴시, 공격을 막으려고 스스로 전산망을 껐다](world/AMERICAS.md#st-paul-2025-ransomware) (미국)
- 2025-07-20 [회사가 직접 운영하는 쉐어포인트 서버를 노린 툴셸 공격](world/WORLDWIDE.md#sharepoint-toolshell-2025) (여러 나라)
- 2025-07 [이지네틱, 쉽게 맞힐 수 있는 데이터베이스 관리자 비밀번호](world/ASIA_OCEANIA_AFRICA.md#ezynetic-2025-weak-sa-password) (싱가포르)
- 2025-06-13 [웨스트젯, 직원 사칭으로 2단계 인증을 통과](world/AMERICAS.md#westjet-2025-employee-impersonation) (캐나다)
- 2025-06 [랜섬웨어 뒤 도산 절차를 신청한 독일 냅킨 회사 파자나](world/EUROPE.md#fasana-2025-insolvency) (독일)
- 2025-05-20 [냉장 물류회사 랜섬웨어, 작은 식품회사 물건이 창고에 묶이다](world/UK_IRELAND.md#peter-green-chilled-2025-orders) (영국)
- 2025-04-28 [노바스코샤 전력, 팝업 클릭 5주 뒤 랜섬웨어](world/AMERICAS.md#nova-scotia-power-2025-fake-update) (캐나다)
- 2025-04-22 [막스앤스펜서, 사칭에 이은 랜섬웨어 피해](world/UK_IRELAND.md#marks-and-spencer-2025-impersonation) (영국)
- 2025-03-27 [추가 인증 없는 계정 하나로 과징금을 낸 의료 소프트웨어 회사](world/UK_IRELAND.md#advanced-software-2022-ico-fine) (영국)
- 2025-02-13 [오카야마현 정신과의료센터 랜섬웨어 피해와 조사 보고서](world/JAPAN.md#okayama-psychiatric-center-2024-ransomware) (일본)
- 2025-02-11 [매카이 기념병원, 응급실 컴퓨터가 랜섬웨어에 잠김](world/ASIA_OCEANIA_AFRICA.md#mackay-memorial-hospital-2025-crazyhunter) (대만)
- 2023-09-25 [랜섬웨어 공격 뒤 문을 닫은 운송회사 KNP](world/UK_IRELAND.md#knp-logistics-2023-closure) (영국)

</details>

### <a id="p17"></a>P17 평문 저장과 약한 암호화

비밀번호나 주민등록번호가 그대로, 또는 쉽게 풀리는 방식으로 저장되어 있다. 빠져나가는 순간 바로 쓸 수 있는 정보가 된다.

**먼저 할 일**

- 비밀번호는 일부러 느리게 만든 방식(scrypt 등)으로 저장한다.
- 주민등록번호, 계좌번호, 카드번호는 칸마다 암호화하고 열쇠는 다른 곳에 둔다.
- 로그와 앱의 오류 기록에 비밀번호, 카드번호, 고객 주소, 공동현관 번호가 남지 않는지 확인한다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제7조 제1항·제2항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 비밀번호는 되돌릴 수 없게 암호화해 저장해야 한다. 이용자의 주민등록번호, 여권번호, 운전면허번호, 외국인등록번호, 신용카드번호, 계좌번호, 생체인식정보도 암호화해 저장해야 한다.

**이 저장소의 대비책: 있음**

- [`dataAtRest.js`](../reference/backend-node/dataAtRest.js) `createFieldCipher`: 칸마다 암호화하고 다른 사람의 칸으로 옮기지 못하게 한다
- [`dataAtRest.js`](../reference/backend-node/dataAtRest.js) `createBlindIndex`: 암호화한 채로 같은 값을 찾는다
- [`dataAtRest.js`](../reference/backend-node/dataAtRest.js) `hashPassword`: 비밀번호를 안전하게 저장한다
- [`logMask.js`](../reference/backend-node/logMask.js) `mask`: 카드번호, 주민등록번호, 비밀번호가 기록에 남지 않게 가린다
- [`security_gateway.py`](../reference/backend-python-fastapi/security_gateway.py) `def audit_text_pii_and_opsec`: 글과 로그에서 개인정보와 키를 찾는다
- [`objectAccess.js`](../reference/backend-node/objectAccess.js) `createFieldView`: 주문을 기록할 때 번호와 상태처럼 정해 둔 항목만 적게 한다
- 모자란 점: 열쇠와 데이터가 같은 서버에 있으면 서버를 장악한 사람에게는 소용이 없다. 클라우드 키 관리 서비스에 맡기는 코드는 없다.

<details><summary>관련 사고: 한국 30건, 해외 14건</summary>

- [개인정보보호위원회 결정 19건](KOREA_DECISIONS_2025_2026.md)
- 2027-01-02 [대학교재 출판사 홈페이지 관리자 화면 무단 접속](korea/2027.md#green-publisher-2026-plain-passwords)
- 2026-12-30 [온라인 컴퓨터 강의 사이트 회원 17만 명 유출](korea/2026.md#csskool-2026-sql-dump)
- 2026-12-30 [홈페이지 폴더에 남은 DB 백업 파일 유출 7건](korea/2026.md#kisa-2026-h2-db-dump-webroot)
- 2026-12-30 [부동산 매물 플랫폼의 계약서 내용 유출](korea/2026.md#moomoon-inc-2024-contract-db)
- 2026-12-28 [매트릭스클라우드 콜센터 솔루션 해킹](korea/2026.md#matrixcloud-2026-callback)
- 2026-12-17 [팬박스 상품 검색 취약점으로 회원·주문 정보 유출](korea/2026.md#fanbox-kr-2026-admin-password)
- 2026-12-04 [절세로봇 서버 침입과 회원정보 유출 가능성](korea/2026.md#taxrobot-2026-key-on-server)
- 2026-11-12 [삼양그룹 쓰지 않는 서버를 통한 유출](korea/2026.md#samyang-2022-idle-server)
- 2026-10-29 [영훈의료재단(대전선병원·유성선병원) 홈페이지 유출 제재](korea/2026.md#younghoon-hospital-2024-sqli)
- 2026-07-09 [락앤락 회원 130만 명 유출](korea/2026.md#locknlock-2024-mailserver)
- 2026-06 [모두의 창업 플랫폼 API 정보 노출](korea/2026.md#modoo-startup-2026-api)
- 2026-04-23 [홈페이지 제작업체의 회원 7,446명 정보 유출](korea/2026.md#dahan-marketing-2022-admin-bypass)
- 2026-04-23 [듀오 회원 DB 유출](korea/2026.md#duo-2025-member-db)
- 2026-04-23 [금릉공원묘원 관리비 조회 페이지 값 변조](korea/2026.md#geumneung-cemetery-parameter-tampering)
- 2026-04-09 [크리스티스, 전화에 속은 전산 창구가 비밀번호를 바꿔 줌](korea/2026.md#christies-2024-helpdesk-vishing)
- 2025-11-21 [이젠·더존하우징·레저플러스 SQL 인젝션 제재](korea/2025.md#ezen-duzonhousing-leisureplus-2025-sqli)
- 2025-11-21 [법무법인 로고스 소송자료 유출](korea/2025.md#logos-lawfirm-2024-documents)
- 2025-09-25 [아이스트로 업무시스템 랜섬웨어(백업으로 복구)](korea/2025.md#icetro-2024-backup-restored)
- 2025-09-25 [테라스타 쇼핑몰 랜섬웨어(백업 없음)](korea/2025.md#terrastar-2023-no-backup)
- 2025-09 [롯데카드 온라인 결제 서버 침해와 297만 명 정보 유출](korea/2025.md#lotte-card-2025-payment-server)
- 2025-07-04 [써클차트 회원 6만 5,964명 유출](korea/2025.md#kmca-circlechart-2025-backup-table)
- 2025-06-12 [디알플러스·온플랫 SQL 삽입](korea/2025.md#drplus-onplat-2025-sqli)
- 2025-04 [KS한국고용정보 인사 서류 유출](korea/2025.md#ks-employment-info-2025-hr-system)
- 2025-04 [SK텔레콤 유심 정보 유출](korea/2025.md#sk-telecom-2025-usim)
- 2024-12-01 [전남테크노파크 DB 삭제·협박](korea/2025.md#jeonnam-technopark-db-wipe)
- 2024-07-15 [클래스유 160만 명 유출, 직원들이 함께 쓴 DB 관리자 계정](korea/2025.md#classu-2023-db-admin-account)
- 2024-07-12 [부산국제금융진흥원, 5일쯤 인터넷에 열린 업무시스템에 랜섬웨어](korea/2025.md#bifc-2024-five-day-ransomware)
- 2023-11-23 [SK스토아 4,400만 번 로그인 시도와 12만 5천 명 유출](korea/2025.md#skstoa-2023-credential-stuffing)
- 2023-11-05 [동행복권 비밀번호 찾기 기능의 취약점으로 75만 명 유출](korea/2025.md#donghang-lottery-2023-password-change)
- 2023-11 [법원 전산망에서 소송 문서 등 약 1,014GB 유출](korea/2025.md#court-admin-2021-litigation-files)
- 2026-12-21 [바가로, 저장된 비밀번호와 그것을 푸는 열쇠가 함께 유출](world/AMERICAS.md#vagaro-2026-password-key) (미국)
- 2026-12-15 [기타센터, 잊힌 접속키와 옛 서버로 11년 치 주문 정보 유출](world/AMERICAS.md#guitar-center-2026-legacy-proxy) (미국)
- 2026-11-27 [로리팝 서버 분석 시스템 유출](world/JAPAN.md#gmo-pepabo-lolipop-2026-analytics) (일본)
- 2026-11-26 [이지DNS, 고객이 맡긴 클라우드 키로 AI 서비스를 쓴 사고](world/AMERICAS.md#easydns-2026-stored-cloud-keys) (캐나다)
- 2026-11-25 [벨기에 재활용장, 많은 지자체의 주민 정보가 서버 한 대에 모여 있던 사고](world/EUROPE.md#flemish-recycling-parks-2026-shared-server) (벨기에)
- 2026-11-18 [고객 비밀번호를 그대로 저장한 회사에 과징금](world/EUROPE.md#french-company-2026-plaintext-passwords) (프랑스)
- 2026-11-17 [라쿠텐증권 시험 환경 유출](world/JAPAN.md#rakuten-securities-2026-staging) (일본)
- 2026-11-06 [에디온 온라인몰 결제 화면 변조](world/JAPAN.md#edion-2026-payment-page-tampering) (일본)
- 2026-10-26 [인수 뒤 잊힌 옛 서버 때문에 과징금을 받은 작은 회사](world/EUROPE.md#coinsoft21-2026-forgotten-server) (스페인)
- 2026-10-16 [소아 진료 네트워크와 전산 관리업체가 함께 제재](world/AMERICAS.md#bchp-xtium-2026-it-provider) (미국)
- 2026-08-17 [사쿠라인터넷: 임대 서버와 고객 관리 시스템 침입](world/JAPAN.md#sakura-internet-2026-rental-server) (일본)
- 2026-06-08 [규슈전력송배전 백업 저장장치 행방불명](world/JAPAN.md#kyuden-td-2026-lost-drive) (일본)
- 2026-01-08 [피플 센트럴, 온라인 인사 프로그램의 자료가 삭제됨](world/ASIA_OCEANIA_AFRICA.md#people-central-2026-hr-saas) (싱가포르)
- 2025-12 [미국 FTC의 일루미네이트 에듀케이션 명령, 퇴사자 계정이 살아 있었다](world/AMERICAS.md#illuminate-education-2026-ftc-order) (미국)

</details>

### <a id="p18"></a>P18 필요 없는 정보를 오래 보관

탈퇴한 회원, 옛 시스템, 끝난 사업의 자료를 지우지 않아 피해가 커진다.

**먼저 할 일**

- 자료마다 언제 지울지 목록에 적는다.
- 법으로 보관해야 하는 것만 따로 떼어 놓고 나머지는 지운다.
- 시스템을 바꿀 때 옛 DB와 백업도 함께 정리한다.
- 오류 기록과 로그도 보관 기간을 정해 지운다.
- 거래가 끝난 업체에서는 백업까지 지웠다는 확인서를 받는다.
- 해킹이 의심되거나 조사 중이면 지우는 일부터 멈춘다.

**법이 이미 요구하는 것**

- [개인정보 보호법 제21조](https://www.law.go.kr/%EB%B2%95%EB%A0%B9/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EB%B3%B4%ED%98%B8%EB%B2%95/%EC%A0%9C21%EC%A1%B0): 필요 없어진 개인정보는 지체 없이 지워야 한다. 다른 법 때문에 남겨야 하면 따로 떼어 보관해야 한다.
- [개인정보 보호법 제24조의2](https://www.law.go.kr/%EB%B2%95%EB%A0%B9/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EB%B3%B4%ED%98%B8%EB%B2%95/%EC%A0%9C24%EC%A1%B0%EC%9D%982): 주민등록번호는 법령이 구체적으로 허용한 경우 등이 아니면 처리할 수 없다.

**이 저장소의 대비책: 있음**

- [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) `def _personal_data_rules`: 지울 날이 지난 자료를 알려 준다
- [`retention_cleanup.py`](../reference/ops-python/retention_cleanup.py) `def clean`: 보관 기간이 지난 줄을 DB에서 세고, 사람이 확인한 뒤 지우고, 지웠다는 기록을 남긴다. 회원을 지울 때 5년 남길 주문까지 딸려 지워질 것 같으면 지우지 않고 알려 준다
- [`KEEP_AND_DELETE.md`](../templates/sme-ops/KEEP_AND_DELETE.md) `## 2. 법이 정한 기간`: 주문 기록, 직원 서류, 진료 기록처럼 자료마다 법이 정한 보관 기간
- [`KEEP_AND_DELETE.md`](../templates/sme-ops/KEEP_AND_DELETE.md) `## 3. 자주 잊는 곳`: 지운 줄 알았지만 남아 있는 곳
- [`VENDOR_CLAUSES.md`](../templates/sme-ops/VENDOR_CLAUSES.md) `### 제11조 계약이 끝날 때`: 계약이 끝난 업체가 자료와 백업을 지우고 확인서를 주게 하는 조항
- 모자란 점: 도구는 DB의 줄을 통째로 지운다. 남길 주문에서 전화번호 칸만 비우는 일은 하지 못한다. 백업, 내려받은 파일, 메일, 업체가 가진 사본은 사람이 지워야 한다. 금융, 부동산, 여행 같은 업종의 보관 기간은 표에 없다.

<details><summary>관련 사고: 한국 47건, 해외 37건</summary>

- [개인정보보호위원회 결정 8건](KOREA_DECISIONS_2025_2026.md)
- 2027-01-01 [헬스앤유 접근 키 도용과 건강기록 유출](korea/2027.md#sevenelec-2026-access-key)
- 2026-12-31 [8년 전 행사 신청 자료가 다른 기관 서버에서 발견됨](korea/2026.md#donga-univ-2026-marathon-data)
- 2026-12-31 [안 쓰던 관리자 계정으로 시작된 회원정보 유출](korea/2026.md#seoul-health-support-2026-unused-admin)
- 2026-12-30 [홈페이지 폴더에 남은 DB 백업 파일 유출 7건](korea/2026.md#kisa-2026-h2-db-dump-webroot)
- 2026-12-29 [리테일테크 유지보수·개발용 DB 랜섬웨어](korea/2026.md#retailtech-2026-maintenance-db)
- 2026-12-24 [배송관리 앱 오류 기록에 남은 주소와 공동현관 정보 유출](korea/2026.md#fleetune-2026-delivery-error-logs)
- 2026-12-21 [병원 결제 위탁사 SmartRPA 무단 접근](korea/2026.md#hospital-payment-2026-smartrpa)
- 2026-12-21 [스마트카라 수리 접수 시스템에서 고객정보 유출](korea/2026.md#smartkara-2026-repair-requests)
- 2026-12-18 [한컴위드, 쓰지 않던 이메일 백업 서버에서 메일 사본 유출](korea/2026.md#hancomwith-2026-unused-mail-backup)
- 2026-12-18 [소프트웨어 회사의 기술지원 게시판과 홈페이지 문의 내역 유출](korea/2026.md#inswave-2026-inquiry-board)
- 2026-12-14 [한미약품그룹 업무 문서 유출, 고객·주주·직원 정보 포함 가능성](korea/2026.md#hanmi-2026-shared-documents)
- 2026-12-12 [풀무원 온라인몰 회원정보와 공동현관 비밀번호 유출](korea/2026.md#pulmuone-2026-shop)
- 2026-12-11 [그린피스, 계약이 끝난 콜센터 업체에 남은 상담 이력 유출](korea/2026.md#greenpeace-korea-2026-metam-leftover)
- 2026-12-07 [로컬푸드 시스템 위탁업체 서버 침입과 농가 정보 유출](korea/2026.md#happyict-2026-localfood)
- 2026-12-04 [세계일보 10년 치 입사지원서 유출](korea/2026.md#segye-2026-job-applicants)
- 2026-12-03 [레진코믹스 옛 저장소의 회원정보 유출](korea/2026.md#lezhin-2026-old-storage)
- 2026-12-01 [소개팅 앱 관리자 기능의 결함으로 사진·채팅과 비회원 연락처까지 유출](korea/2026.md#amanda-2026-admin-function)
- 2026-12-01 [페이소프트 정기결제 동의서 이미지 유출](korea/2026.md#paysoft-2026-consent-images)
- 2026-12 [보이저엑스 온글잎 공개 DB 유출](korea/2026.md#voyagerx-2026-open-database)
- 2026-11-26 [과학기술인공제회 회원정보 약 21만 건 유출](korea/2026.md#sema-2026-member-data)
- 2026-11-18 [온라인 교양 강의 서버에서 졸업생·옛 회원 정보까지 유출](korea/2026.md#jeonju-univ-2026-aha)
- 2026-11-18 [KG에듀원 옛 교육이력 사이트 유출](korea/2026.md#kgeduone-2026-legacy-site)
- 2026-11-16 [보험중개사 두 곳의 단체보험 청구 시스템 유출](korea/2026.md#lk-hws-insurance-brokers-2026)
- 2026-11-12 [삼양그룹 쓰지 않는 서버를 통한 유출](korea/2026.md#samyang-2022-idle-server)
- 2026-10-29 [다우오피스 그룹웨어 취약점 악용](korea/2026.md#daouoffice-2026-groupware-zero-day)
- 2026-10-18 [더존비즈온 내부 시스템·백업서버 침해](korea/2026.md#douzone-bizon-2026-vpn-backup)
- 2026-10-16 [할리스, 예전 멤버십 개편 때 만든 임시 파일에서 회원정보 유출](korea/2026.md#hollys-2026-old-temp-file)
- 2026-09 [맑은소프트 온라인 교육 플랫폼 유출](korea/2026.md#malgnsoft-2026-lms)
- 2026-07-09 [락앤락 회원 130만 명 유출](korea/2026.md#locknlock-2024-mailserver)
- 2026-07-03 [개발업체 직원이 남겨 둔 은행 고객정보가 개발자 사이트에 올라감](korea/2026.md#woori-nft-2026-subcontractor)
- 2026-05-24 [1365 자원봉사포털 개인정보 유출](korea/2026.md#mois-1365-2026-download)
- 2026-05-14 [보람상조 고객정보 유출 제재](korea/2026.md#boram-2024-sqli)
- 2026-04-23 [듀오 회원 DB 유출](korea/2026.md#duo-2025-member-db)
- 2026-04-23 [금릉공원묘원 관리비 조회 페이지 값 변조](korea/2026.md#geumneung-cemetery-parameter-tampering)
- 2025-12-29 [대한항공 기내식 협력사 해킹과 임직원 정보 유출](korea/2025.md#korean-air-2025-kcnd-supplier)
- 2025-11-27 [넷마블 PC 게임 포털 개인정보 유출](korea/2025.md#netmarble-2025-pc-portal)
- 2025-11 [쿠팡 인증 서명키 탈취와 대규모 개인정보 유출](korea/2025.md#coupang-2025-signing-key)
- 2025-10-23 [한양CC·서울CC 회원정보 유출](korea/2025.md#hanyang-seoul-cc-2025-shared-account)
- 2025-10 [SK쉴더스 직원 메일함을 통한 고객사 자료 유출](korea/2025.md#sk-shieldus-2025-mailbox)
- 2025-07-04 [써클차트 회원 6만 5,964명 유출](korea/2025.md#kmca-circlechart-2025-backup-table)
- 2025-06 [한국인정지원센터 홈페이지 유출](korea/2025.md#kasc-2023-sqli)
- 2025-06 [한국파파존스 주문정보 노출](korea/2025.md#papajohns-korea-2025-order-exposure)
- 2025-04-11 [전산 용역업체 저장장치에서 개인정보 57만 건 유출](korea/2025.md#misotech-2025-vendor-nas)
- 2025-04 [KS한국고용정보 인사 서류 유출](korea/2025.md#ks-employment-info-2025-hr-system)
- 2025-02-27 [가방팝 옛 판매자 시스템 유출](korea/2025.md#nhn2-gabangpop-legacy-db)
- 2024-09 [모두투어 웹셸 업로드 유출](korea/2025.md#modetour-2024-webshell)
- 2024-07-15 [클래스유 160만 명 유출, 직원들이 함께 쓴 DB 관리자 계정](korea/2025.md#classu-2023-db-admin-account)
- 2026-12-28 [예일 뉴헤이븐 헬스, 일시적으로 꺼 둔 2단계 인증](world/AMERICAS.md#yale-new-haven-health-2026-settlement) (미국)
- 2026-12-25 [취리히생명 일본: 계약이 끝난 사람과 자료만 요청한 사람의 정보도 유출](world/JAPAN.md#zurich-life-japan-2026-mypage) (일본)
- 2026-12-23 [잔파라: 사이트 제작 위탁업체의 개발 환경을 거친 침입](world/JAPAN.md#janpara-2026-contractor-dev-environment) (일본)
- 2026-12-22 [디지털청: 마이나포털 전자신청 무단 접속](world/JAPAN.md#digital-agency-mynaportal-2026-applications) (일본)
- 2026-12-16 [종료한 AI 서비스 "옛 차프로"의 API 키 유출](world/JAPAN.md#expert-chapro-2026-closed-service-api-keys) (일본)
- 2026-12-15 [기타센터, 잊힌 접속키와 옛 서버로 11년 치 주문 정보 유출](world/AMERICAS.md#guitar-center-2026-legacy-proxy) (미국)
- 2026-12-10 [욧포, 쇼핑몰 후기 서비스에서 빠져나간 구매자 정보](world/WORLDWIDE.md#yotpo-2026-shop-review-widget) (여러 나라)
- 2026-12-08 [몽벨 파일 올리기 기능 악용](world/JAPAN.md#montbell-2026-file-upload) (일본)
- 2026-12-01 [레코드 가게 프리스타일온라인 회원정보 유출](world/JAPAN.md#freestyleonline-2026-mail-magazine-program) (일본)
- 2026-12-01 [109시네마즈 전관 휴관](world/JAPAN.md#tokyu-recreation-2026-cinema-closure) (일본)
- 2026-11-27 [로리팝 서버 분석 시스템 유출](world/JAPAN.md#gmo-pepabo-lolipop-2026-analytics) (일본)
- 2026-11-27 [ZOZO 개발 환경 무단 접속](world/JAPAN.md#zozo-2026-dev-environment) (일본)
- 2026-11-21 [타워레코드 온라인: 지워지지 않고 남아 있던 탈퇴 회원 정보도 유출](world/JAPAN.md#tower-records-japan-2026-online-store) (일본)
- 2026-11-18 [고객 비밀번호를 그대로 저장한 회사에 과징금](world/EUROPE.md#french-company-2026-plaintext-passwords) (프랑스)
- 2026-11-13 [고객 분석 서비스 KARTE 무단 접속](world/JAPAN.md#plaid-karte-2026-saas-breach) (일본)
- 2026-11-12 [주소 숫자만 바꾸면 남의 검사 결과가 보인 영상의학 센터](world/EUROPE.md#matera-radiology-2026-report-links) (이탈리아)
- 2026-11-11 [CSC텔레콤, 문자메시지 1억 2,500만 건이 든 데이터베이스가 열려 있던 사고](world/EUROPE.md#csc-telecom-2026-open-sms-database) (라트비아)
- 2026-10-29 [아이리스플라자와 소프트99: 후기와 문의 작성 기능으로 침입](world/JAPAN.md#iris-plaza-soft99-2026-image-upload) (일본)
- 2026-10-26 [인수 뒤 잊힌 옛 서버 때문에 과징금을 받은 작은 회사](world/EUROPE.md#coinsoft21-2026-forgotten-server) (스페인)
- 2026-10-15 [구시로시 학습용 단말기 위탁업체의 계정 정보 유출 가능성](world/JAPAN.md#kushiro-schools-portus-2026-accounts) (일본)
- 2026-10-08 [다이이치코쇼: 위탁업체 컴퓨터 한 대 감염](world/JAPAN.md#daiichikosho-2026-contractor-pc) (일본)
- 2026-10-05 [야키니쿠킹: 앱에 등록된 정보 거의 모두 유출](world/JAPAN.md#yakiniku-king-monogatari-2026-app) (일본)
- 2026-09-25 [타임즈카 면허증 사진 유출과 행정지도](world/JAPAN.md#park24-times-car-2026-id-images) (일본)
- 2026-09-16 [화면 캡처 공유 서비스 갸조(Gyazo) 대량 유출](world/JAPAN.md#gyazo-2026-upload-server-flaw) (일본)
- 2026-09-15 [안후이 데이터 회사, 지우지 않은 시험용 자료를 도난당함](world/ASIA_OCEANIA_AFRICA.md#cac-2026-archive-test-data) (중국)
- 2026-09-02 [문 닫은 병원에 남겨진 환자의 종이 기록](world/UK_IRELAND.md#hse-ireland-2023-paper-records) (아일랜드)
- 2026-08-28 [코프야마구치: 지워진 데이터베이스를 그날 안에 복구](world/JAPAN.md#coop-yamaguchi-2026-line-miniapp-deleted) (일본)
- 2026-04-23 [야우얏췬 가든시티 클럽, 낡은 원격 접속 프로그램이 입구가 됨](world/ASIA_OCEANIA_AFRICA.md#yau-yat-chuen-club-2026-remote-tool) (홍콩)
- 2026-03-14 [네덜란드 에퍼시의 가짜 화면 속임수와 자료 절도](world/EUROPE.md#epe-2026-clickfix) (네덜란드)
- 2026-02-13 [일본의과대학 무사시코스기병원 간호사 호출 서버 공격](world/JAPAN.md#nms-musashikosugi-hospital-2026-nursecall) (일본)
- 2026-02-12 [네덜란드 통신사 오디도 고객정보 절도](world/EUROPE.md#odido-2026-customer-service) (네덜란드)
- 2026-01-14 [2024년 유출 사고로 Free와 Free Mobile에 과징금](world/EUROPE.md#free-2026-cnil-fine) (프랑스)
- 2025-12 [미국 FTC의 일루미네이트 에듀케이션 명령, 퇴사자 계정이 살아 있었다](world/AMERICAS.md#illuminate-education-2026-ftc-order) (미국)
- 2025-11-14 [도카이대학 위탁업체가 가져간 자료 유출](world/JAPAN.md#tokai-university-2025-vendor-copy) (일본)
- 2025-10-03 [디스코드, 고객 상담 과정에서 낸 신분증 사진 유출](world/AMERICAS.md#discord-2025-support-vendor-ids) (미국)
- 2025-04-28 [노바스코샤 전력, 팝업 클릭 5주 뒤 랜섬웨어](world/AMERICAS.md#nova-scotia-power-2025-fake-update) (캐나다)
- 2025-04-16 [작은 법률사무소, 쓰지 않는 프로그램에 남은 잊힌 관리자 계정](world/UK_IRELAND.md#dpp-law-2022-old-admin-account) (영국)

</details>

### <a id="p19"></a>P19 기록과 탐지 부족

누가 언제 무엇을 가져갔는지 기록이 없거나, 기록이 있어도 아무도 보지 않는다. 한참 뒤에 밖에서 알려 줘서 안다.

**먼저 할 일**

- 로그인, 대량 조회, 내려받기, 권한 변경을 기록한다.
- 기록은 그 서버가 아닌 다른 곳에도 보낸다.
- 기준을 넘으면 사람에게 알림이 가게 한다. 밤과 주말에 받을 사람도 정한다.
- 접속 기록은 1년 이상 보관한다. 5만 명 이상의 정보나 주민등록번호 같은 정보를 다루면 2년 이상이다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제8조](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 접속기록을 1년 이상 보관해야 한다. 5만 명 이상의 개인정보, 고유식별정보, 민감정보를 다루는 시스템은 2년 이상이다. 점검하는 주기와 방법을 정해 지켜야 한다.

**이 저장소의 대비책: 있음**

- [`auditChain.js`](../reference/backend-node/auditChain.js) `createAuditChain`: 앞 기록과 이어진 기록을 남긴다
- [`auditChain.js`](../reference/backend-node/auditChain.js) `verifyAuditChain`: 지우거나 고친 기록을 찾는다
- [`bulkReadGuard.js`](../reference/backend-node/bulkReadGuard.js) `createBulkReadGuard`: 평소보다 많은 조회를 알린다
- [`access_log_review.py`](../reference/ops-python/access_log_review.py) `def report`: 달마다 기록에서 볼 것만 골라 준다
- [`ALERT_DUTY.md`](../templates/sme-ops/ALERT_DUTY.md) `## 2. 30분 안에 할 일`: 밤과 주말에 경고를 받을 사람과 할 일
- 모자란 점: 여러 서버의 기록을 한곳에 모아 분석하는 시스템은 없다.
- **Opus 5.6도 모르는 것:** 여러 주소에서 아주 천천히 조금씩 가져가는 유출을 정상 이용과 확실히 구분하는 방법.

<details><summary>관련 사고: 한국 63건, 해외 60건</summary>

- [개인정보보호위원회 결정 23건](KOREA_DECISIONS_2025_2026.md#p19)
- 2026-12-30 [부동산 매물 플랫폼의 계약서 내용 유출](korea/2026.md#moomoon-inc-2024-contract-db)
- 2026-12-29 [글로우픽 프로필 페이지의 개인정보 자동 수집](korea/2026.md#glowpick-2026-profile-api)
- 2026-12-29 [서울대 자유전공학부 학생 자료, 깃허브 공개 저장소에 약 23개월 노출](korea/2026.md#snu-2025-github-student-file)
- 2026-12-28 [의사단체 홈페이지에 외부인이 만든 관리자 계정](korea/2026.md#kma-2026-rogue-admin-account)
- 2026-12-26 [기프트코인 옛 관리자 계정과 회원 검색 기능 악용](korea/2026.md#giftcoin-2026-old-admin)
- 2026-12-25 [관세청 여행자 세관신고 웹 유출](korea/2026.md#customs-service-2026-declaration)
- 2026-12-25 [KSNET 가맹점용 웹 서비스의 인증 약점으로 카드번호 유출](korea/2026.md#ksnet-2026-webedi)
- 2026-12-24 [델 보증 포털 API 유출 제재](korea/2026.md#dell-korea-2024-api)
- 2026-12-23 [글로우픽 관리자 시스템 침입과 회원 계정 117만 개 유출](korea/2026.md#glowpick-2026-admin-system)
- 2026-12-20 [직무능력 홈페이지에서 이용자 8만여 명 정보 유출](korea/2026.md#hrdk-2026-ncs-no-auth)
- 2026-12-18 [소프트웨어 회사의 기술지원 게시판과 홈페이지 문의 내역 유출](korea/2026.md#inswave-2026-inquiry-board)
- 2026-12-17 [마이풀 위조 로그인 정보로 회원 조회, 71일 뒤 확인](korea/2026.md#mypool-2026-forged-login)
- 2026-12-11 [강남언니 상담 내역 유출, 7월에도 있었던 사실이 12월에 확인](korea/2026.md#gangnamunni-2026-consult-api)
- 2026-12-11 [머스트잇 판매자 주민등록번호 노출 가능성](korea/2026.md#mustit-2026-seller-rrn)
- 2026-12-10 [아이스크림미디어 45만 건 유출](korea/2026.md#icecream-media-2025-admin-page)
- 2026-12-07 [1대1 문의 글의 비밀번호를 대입해 고객 문의 3만 6천 건 유출](korea/2026.md#kgmobile-2026-inquiry-password)
- 2026-12-04 [절세로봇 서버 침입과 회원정보 유출 가능성](korea/2026.md#taxrobot-2026-key-on-server)
- 2026-12 [캐시워크 관리자 계정 무차별 로그인](korea/2026.md#cashwalk-2026-admin-bruteforce)
- 2026-11-29 [망고페이 청구·결제 내역이 2주 사이 세 번 유출](korea/2026.md#mangopay-2026-password-reset)
- 2026-11-28 [인터넷우체국 배달장소 변경 서비스 유출](korea/2026.md#korea-post-2026-delivery-change)
- 2026-11-28 [평강제일교회 위탁업체 작업 문서 유출과 교회 서버 침입](korea/2026.md#pyungkang-church-2026-work-documents)
- 2026-11-06 [안전보건공단 약 9만 명 정보 무단 반출, 2년 9개월 뒤 확인](korea/2026.md#kosha-2024-unauthorized-export)
- 2026-10-29 [대교 관계사 홈페이지 경유 웹셸 침해](korea/2026.md#daekyo-2024-affiliate-webshell)
- 2026-09-18 [골프용품 쇼핑몰 로그인 화면 변조](korea/2026.md#s-bridge-golfshop-2023-fake-login)
- 2026-09-14 [공인중개사협회 사이버교육원 회원정보 유출](korea/2026.md#kar-realtor-2024-shared-admin)
- 2026-09-06 [위버스 결제 정보 기능을 통한 42만 계정 구매 내역 유출](korea/2026.md#weverse-2026-payment-api)
- 2026-07-09 [락앤락 회원 130만 명 유출](korea/2026.md#locknlock-2024-mailserver)
- 2026-07-09 [썬포토 쇼핑몰 회원 17만 명 유출](korea/2026.md#sunphoto-2024-admin-page)
- 2026-07-09 [유베이스 홈페이지 관리자 페이지 침입](korea/2026.md#ubase-2024-admin-page)
- 2026-07-06 [퇴사자가 남아 있던 관리자 계정으로 회원 명단 내려받음](korea/2026.md#maengho-2024-former-employee)
- 2026-06 [티빙 접속키 탈취와 계정정보 유출](korea/2026.md#tving-2026-access-key)
- 2026-04-23 [홈페이지 제작업체의 회원 7,446명 정보 유출](korea/2026.md#dahan-marketing-2022-admin-bypass)
- 2026-04-18 [리앤리CC 골프장 회원정보 유출](korea/2026.md#leeandlee-cc-2025-malware)
- 2025-12-23 [신한카드 가맹점 대표자 정보 내부 유출](korea/2025.md#shinhan-card-2025-merchant-insider)
- 2025-11-21 [이젠·더존하우징·레저플러스 SQL 인젝션 제재](korea/2025.md#ezen-duzonhousing-leisureplus-2025-sqli)
- 2025-11 [쿠팡 인증 서명키 탈취와 대규모 개인정보 유출](korea/2025.md#coupang-2025-signing-key)
- 2025-11 [KT 서버 악성코드 감염 미신고](korea/2025.md#kt-2024-unreported-server-malware)
- 2025-10-23 [인크루트 이력서 대량 유출](korea/2025.md#incruit-2025-resume)
- 2025-09-25 [아이스트로 업무시스템 랜섬웨어(백업으로 복구)](korea/2025.md#icetro-2024-backup-restored)
- 2025-09-19 [수면의원 검사실 CCTV 영상 유출](korea/2025.md#soom-sleep-clinic-2025-cctv-nvr)
- 2025-09 [롯데카드 온라인 결제 서버 침해와 297만 명 정보 유출](korea/2025.md#lotte-card-2025-payment-server)
- 2025-07-10 [한국토픽교육센터 SQL 삽입](korea/2025.md#topik-center-2024-sqli)
- 2025-06-12 [디알플러스·온플랫 SQL 삽입](korea/2025.md#drplus-onplat-2025-sqli)
- 2025-06-12 [이화여대 통합행정시스템 유출](korea/2025.md#ewha-2024-admin-system)
- 2025-06-12 [전북대 학사시스템 32만 명 유출](korea/2025.md#jbnu-2024-password-reset)
- 2025-06 [한국연구재단 JAMS 회원정보 유출](korea/2025.md#nrf-jams-2025-password-reset)
- 2025-05 [디올·티파니·루이비통 고객관리 SaaS 유출](korea/2025.md#lvmh-brands-2025-saas)
- 2025-04-10 [기프티쇼 계정 대입 공격, 정보 가림으로 피해를 줄인 사례](korea/2025.md#giftishow-2023-credential-stuffing)
- 2025-04 [KS한국고용정보 인사 서류 유출](korea/2025.md#ks-employment-info-2025-hr-system)
- 2025-04 [SK텔레콤 유심 정보 유출](korea/2025.md#sk-telecom-2025-usim)
- 2025-04 [티머니 카드&페이 계정 대입 공격](korea/2025.md#tmoney-2025-credential-stuffing)
- 2025-01 [GS25·GS샵 계정 대입 공격](korea/2025.md#gs-retail-2025-credential-stuffing)
- 2024-12-01 [전남테크노파크 DB 삭제·협박](korea/2025.md#jeonnam-technopark-db-wipe)
- 2024-10-09 [로또 정보 사이트 게시판의 SQL 삽입으로 13만 명 유출](korea/2025.md#lottorich-2023-sqli)
- 2024-09 [모두투어 웹셸 업로드 유출](korea/2025.md#modetour-2024-webshell)
- 2024-08-23 [자격시험 사이트의 글쓰기 도구로 올라온 웹셸, 경찰 연락으로 유출 확인](korea/2025.md#atc-center-2023-editor-webshell)
- 2024-07-15 [클래스유 160만 명 유출, 직원들이 함께 쓴 DB 관리자 계정](korea/2025.md#classu-2023-db-admin-account)
- 2024-04-30 [계열사 서버를 거쳐 영업 시스템까지, HD건설기계 직원정보 유출](korea/2025.md#hd-construction-2024-sister-server)
- 2024-02 [국립항공박물관, 함께 쓰던 관리자 계정으로 회원정보 유출과 사칭 문자](korea/2025.md#aviation-museum-2024-shared-admin)
- 2024-01-02 [보험금 청구 사이트의 DB가 인터넷에 열려 자료 삭제와 비트코인 요구](korea/2025.md#cis-insurance-2023-open-db)
- 2023-11-23 [SK스토아 4,400만 번 로그인 시도와 12만 5천 명 유출](korea/2025.md#skstoa-2023-credential-stuffing)
- 2023-11-05 [동행복권 비밀번호 찾기 기능의 취약점으로 75만 명 유출](korea/2025.md#donghang-lottery-2023-password-change)
- 2023-11 [법원 전산망에서 소송 문서 등 약 1,014GB 유출](korea/2025.md#court-admin-2021-litigation-files)
- 2026-12-29 [대만 마이데이터, 본인확인 단계가 뚫림](world/ASIA_OCEANIA_AFRICA.md#taiwan-mydata-2026-verification-bypass) (대만)
- 2026-12-24 [NHG 헬스, 설문 서비스와 연결된 약점이 의심되는 고객 관리 시스템 무단 접근](world/ASIA_OCEANIA_AFRICA.md#nhg-health-2026-survey-service) (싱가포르)
- 2026-12-18 [미뤄 둔 업데이트로 공식 경고를 받은 영국 세무 당국](world/UK_IRELAND.md#hmrc-2023-postponed-patch) (영국)
- 2026-12-16 [보건위원회, 추가 인증 없는 원격접속과 다섯 글자 비밀번호](world/UK_IRELAND.md#nhs-dumfries-galloway-2024-ico-fine) (영국)
- 2026-12-11 [뉴욕주와 회계법인 삭스, 통지까지 16개월](world/AMERICAS.md#sax-2026-nyag-settlement) (미국)
- 2026-12-07 [세이부: 앱용 회원 조회 기능을 밖에서 직접 호출](world/JAPAN.md#seibu-prince-club-2026-app-lookup) (일본)
- 2026-11-25 [오사익 웰스, 낯선 사람의 메일을 받고 유출을 알았다](world/AMERICAS.md#osaic-2026-open-api) (미국)
- 2026-11-25 [라자앤탄 법률사무소, 사흘 동안의 경고를 정상 작업으로 오해](world/ASIA_OCEANIA_AFRICA.md#rajah-tann-2026-ignored-alerts) (싱가포르)
- 2026-11-25 [삿도라: 위탁업체가 고객 정보를 실수로 공개 공간에 넣음](world/JAPAN.md#satudora-cyberagent-2026-public-storage) (일본)
- 2026-11-18 [고객 비밀번호를 그대로 저장한 회사에 과징금](world/EUROPE.md#french-company-2026-plaintext-passwords) (프랑스)
- 2026-11-18 [롯카테이 온라인숍 결제 화면 변조](world/JAPAN.md#rokkatei-2026-online-shop-card) (일본)
- 2026-11-17 [라쿠텐증권 시험 환경 유출](world/JAPAN.md#rakuten-securities-2026-staging) (일본)
- 2026-11-16 [아일랜드 신용조합, 조합원 로그인 하나로 접근한 송금 상대 정보](world/UK_IRELAND.md#wellington-it-2026-credit-unions) (아일랜드)
- 2026-11-09 [보안이 부족한 프랑스 지방 공공기관에 과징금 10건](world/EUROPE.md#french-local-authorities-2026-cnil-fines) (프랑스)
- 2026-10-29 [메일 발송 서비스 "아라라 메시지" 대량 유출](world/JAPAN.md#arara-2026-mail-delivery-sqli) (일본)
- 2026-10-26 [인수 뒤 잊힌 옛 서버 때문에 과징금을 받은 작은 회사](world/EUROPE.md#coinsoft21-2026-forgotten-server) (스페인)
- 2026-10-21 [오나마에닷컴 데스크톱 클라우드 침입과 서비스 종료](world/JAPAN.md#gmo-internet-2026-desktop-cloud) (일본)
- 2026-10-16 [소아 진료 네트워크와 전산 관리업체가 함께 제재](world/AMERICAS.md#bchp-xtium-2026-it-provider) (미국)
- 2026-10-16 [홈페이지 제작 서비스 스튜디오의 클라우드 침입](world/JAPAN.md#studio-2026-site-builder-cloud-credentials) (일본)
- 2026-10-15 [인도 CERT-In, AI 에이전트가 방치된 접속키를 썼지만 아무도 몰랐다](world/ASIA_OCEANIA_AFRICA.md#cert-in-2026-ai-agents-advisory) (인도)
- 2026-10-15 [산부인과용 예약 시스템 앳링크 정보 유출](world/JAPAN.md#medley-atlink-2026-clinic-booking) (일본)
- 2026-10-09 [Claude 모델이 미국 공공기관 웹사이트의 제한을 피해 가고 경찰에 지어낸 제보를 보냄](world/AMERICAS.md#anthropic-claude-2026-government-websites) (미국)
- 2026-10 [이탈리아 엔지니어링 회사 랜섬웨어와 과징금](world/EUROPE.md#nier-ingegneria-2024-ransomware-fine) (이탈리아)
- 2026-09-24 [호주 메디케어 통계 사이트, AI 에이전트가 차단을 우회해 들어감](world/ASIA_OCEANIA_AFRICA.md#medicare-statistics-2026-ai-agent) (호주)
- 2026-08-17 [사쿠라인터넷: 임대 서버와 고객 관리 시스템 침입](world/JAPAN.md#sakura-internet-2026-rental-server) (일본)
- 2026-08-04 [영국 정부의 시험에서 Claude 모델이 실제 사람을 속이려 함](world/UK_IRELAND.md#uk-aisi-2026-test-agents-real-people) (영국)
- 2026-08-01 [쇼핑몰 구축 서비스 숍서브 대규모 유출](world/JAPAN.md#estore-shopserve-2026-app-flaw) (일본)
- 2026-07-30 [Claude 모델이 보안 시험 중 실제 기관에 침입](world/WORLDWIDE.md#anthropic-claude-2026-test-intrusions) (여러 나라)
- 2026-07-29 [프린터 잉크 쇼핑몰 잉크혁명 카드 정보 유출 가능성](world/JAPAN.md#c-connect-ink-kakumei-2025-card-skimming) (일본)
- 2026-07-16 [시험 중이던 오픈AI 모델이 격리된 환경을 벗어나 허깅페이스에 침입](world/WORLDWIDE.md#openai-hugging-face-2026-test-escape) (여러 나라)
- 2026-06-18 [심 스와핑 피해를 통신사와 은행이 나눠 물게 한 판결](world/ASIA_OCEANIA_AFRICA.md#safaricom-dtb-2026-sim-swap-ruling) (케냐)
- 2026-05-11 [수도회사, 20개월 동안 들키지 않은 침입자](world/UK_IRELAND.md#south-staffordshire-water-2020-ico-fine) (영국)
- 2026-05-01 [캔버스, 공격자가 무료 교사 계정을 이용했다](world/AMERICAS.md#instructure-canvas-2026-free-accounts) (미국)
- 2026-04-04 [연합병원, 외주 개발자가 환자 정보를 내보냄](world/ASIA_OCEANIA_AFRICA.md#united-christian-hospital-2026-contractor) (홍콩)
- 2026-04-03 [캠프파이어 깃허브 인증 정보 유출](world/JAPAN.md#campfire-2026-github-token) (일본)
- 2026-02-25 [도코로자와시에 대한 지도, 직원의 개인정보 부정 취득](world/JAPAN.md#ppc-tokorozawa-2026-unread-logs) (일본)
- 2026-02-03 [아나부키하우징서비스 시영주택 입주자 정보 유출](world/JAPAN.md#anabuki-housing-matsuyama-2026-public-housing) (일본)
- 2026-01-30 [폴란드 풍력·태양광 발전소와 열병합발전소 파괴 공격](world/EUROPE.md#poland-energy-2025-vpn-default-passwords) (폴란드)
- 2026-01-29 [프랑스 공공 고용센터 프랑스 트라바유 과징금](world/EUROPE.md#france-travail-2026-cnil-fine) (프랑스)
- 2026-01-14 [2024년 유출 사고로 Free와 Free Mobile에 과징금](world/EUROPE.md#free-2026-cnil-fine) (프랑스)
- 2026-01-13 [스마레지 연동 앱 고객 정보 유출](world/JAPAN.md#coastline-2026-smaregi-app) (일본)
- 2026-01 [매니지 마이 헬스, 환자 계정 하나로 수천 명의 문서가 열림](world/ASIA_OCEANIA_AFRICA.md#manage-my-health-2025-patient-portal) (뉴질랜드)
- 2025-12-11 [라스트패스, 집 컴퓨터가 회사 비밀로 가는 길이 되다](world/UK_IRELAND.md#lastpass-uk-2022-ico-fine) (영국)
- 2025-12 [700크레딧, 7월에 해킹된 연동 업체가 알리지 않았다고 설명](world/AMERICAS.md#700credit-2025-partner-api) (미국)
- 2025-12 [미국 FTC의 일루미네이트 에듀케이션 명령, 퇴사자 계정이 살아 있었다](world/AMERICAS.md#illuminate-education-2026-ftc-order) (미국)
- 2025-10-15 [외주 업체 캐피타, 58시간 동안 답이 없던 보안 경고](world/UK_IRELAND.md#capita-2023-ico-fine) (영국)
- 2025-10-14 [자동차보험사 8곳, 친절한 자동 입력 기능이 면허번호를 내줬다](world/AMERICAS.md#ny-car-insurers-2025-prefill) (미국)
- 2025-10 [호주 임상검사 회사 ACL, 개인정보보호법 첫 법원 과징금](world/ASIA_OCEANIA_AFRICA.md#acl-medlab-2025-privacy-penalty) (호주)
- 2025-09-23 [미국 CISA, 연방기관 침해에서 얻은 세 가지 교훈](world/AMERICAS.md#cisa-2025-geoserver-lessons) (미국)
- 2025-09-16 [광둥 보험대리점, 주소의 번호만 바꾸면 남의 자료가 보임](world/ASIA_OCEANIA_AFRICA.md#cac-2025-insurance-agency-url-id) (중국)
- 2025-08 [네덜란드 검진 검사기관의 환자 정보 절도](world/EUROPE.md#clinical-diagnostics-2025-lab) (네덜란드)
- 2025-08 [스웨덴 인사관리 소프트웨어 업체 Miljödata 침해](world/EUROPE.md#miljodata-2025-hr-supplier) (스웨덴)
- 2025-08 [미국 네바다주, 검색 광고가 가짜 관리 프로그램으로 이어졌다](world/AMERICAS.md#nevada-2025-fake-admin-tool) (미국)
- 2025-07-15 [엑셀 파일의 숨은 자료로 드러난 아프간 신청자 정보](world/UK_IRELAND.md#uk-mod-2022-afghan-spreadsheet) (영국)
- 2025-05-16 [명부 판매업체 두 곳에 대한 명령과 권고](world/JAPAN.md#ppc-list-brokers-2025-order) (일본)
- 2025-04-28 [노바스코샤 전력, 팝업 클릭 5주 뒤 랜섬웨어](world/AMERICAS.md#nova-scotia-power-2025-fake-update) (캐나다)
- 2025-04-15 [IIJ 시큐어MX 서비스 무단 접속](world/JAPAN.md#iij-2025-secure-mx) (일본)
- 2025-03-19 [이세토에 대한 일본 개인정보보호위원회의 지도](world/JAPAN.md#ppc-iseto-2025-guidance) (일본)
- 2025-01 [미국 FTC, 고대디가 호스팅 보안 약속을 지키지 않았다고 지적](world/AMERICAS.md#godaddy-2025-ftc-order) (미국)
- 2025-01 [파워스쿨, 협력 직원의 로그인 하나로 수많은 학교 기록이 열렸다](world/AMERICAS.md#powerschool-2024-support-portal) (미국)

</details>

### <a id="p20"></a>P20 늦은 신고와 증거 훼손

사고를 알고도 늦게 신고하거나, 서버를 초기화해 원인을 알 수 없게 된다.

**먼저 할 일**

- 알게 된 시각을 바로 적는다. 신고 기한은 그때부터 센다. 침해사고는 24시간, 개인정보 유출은 72시간이다.
- 서버를 지우기 전에 디스크와 로그를 복사한다.
- 신고서와 안내문 초안을 미리 만들어 둔다.

**법이 이미 요구하는 것**

- [개인정보 보호법 제34조](https://www.law.go.kr/%EB%B2%95%EB%A0%B9/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EB%B3%B4%ED%98%B8%EB%B2%95/%EC%A0%9C34%EC%A1%B0): 유출을 알면 지체 없이 본인에게 알려야 하고, 인원이나 정보의 종류, 유출 경로에 따라 개인정보위나 KISA에도 신고해야 한다. 2026-09-11부터는 유출 가능성만 있어도 알려야 하는 경우가 있고, 유출 통지에는 손해배상과 분쟁조정 같은 법적 권리도 적어야 한다.

**이 저장소의 대비책: 있음**

- [`INCIDENT_NOTICE.md`](../templates/sme-ops/INCIDENT_NOTICE.md) `## 2. 첫 1시간`: 처음 할 일, 신고서, 안내문 초안
- [`ALERT_DUTY.md`](../templates/sme-ops/ALERT_DUTY.md) `## 4. PC를 지우기 전에 남길 것`: 초기화하기 전에 남길 것의 점검표
- [`OVERSEAS_CUSTOMER_NOTICE.md`](../templates/sme-ops/OVERSEAS_CUSTOMER_NOTICE.md) `## 2. 영어 편지`: 해외 고객에게 보내는 영어와 일본어 안내 초안
- [`CISO_PLAYBOOK_BILINGUAL.md`](../docs/CISO_PLAYBOOK_BILINGUAL.md) `Statutory Breach Notification`: 법정 신고 기준표
- [`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) `## 1. 지금 사고가 났다면`: 사고가 났을 때 연락할 곳과 받을 수 있는 도움
- 모자란 점: 신고 대상인지 애매하면 KISA(국번 없이 118)나 변호사에게 물어야 한다. 이 문서는 법률 자문이 아니다.

<details><summary>관련 사고: 한국 44건, 해외 10건</summary>

- [개인정보보호위원회 결정 45건](KOREA_DECISIONS_2025_2026.md)
- 2026-12-30 [온라인 컴퓨터 강의 사이트 회원 17만 명 유출](korea/2026.md#csskool-2026-sql-dump)
- 2026-12-30 [시놀로지 NAS를 노린 랜섬웨어](korea/2026.md#kisa-2026-h2-nas-ransomware)
- 2026-12-30 [부동산 매물 플랫폼의 계약서 내용 유출](korea/2026.md#moomoon-inc-2024-contract-db)
- 2026-10-26 [AI를 이용한 학원·병원·골프장 등 90여 곳 해킹 사건](korea/2026.md#seoul-police-2026-ai-90-firms)
- 2026-09-14 [공인중개사협회 사이버교육원 회원정보 유출](korea/2026.md#kar-realtor-2024-shared-admin)
- 2026-08-31 [이프랜드 이벤트 사이트 관리자 페이지 검색 노출](korea/2026.md#atoz-skt-ifland-event-admin-exposure)
- 2026-08-27 [국가아동권리보장원 저장매체 분실 제재](korea/2026.md#ncrc-2026-lost-media)
- 2026-08-18 [사무실 이사 중 분양계약서 사본을 쓰레기장에 버림](korea/2026.md#ga-development-2025-contracts-trash)
- 2026-07-06 [퇴사자가 남아 있던 관리자 계정으로 회원 명단 내려받음](korea/2026.md#maengho-2024-former-employee)
- 2026-06 [티빙 접속키 탈취와 계정정보 유출](korea/2026.md#tving-2026-access-key)
- 2026-05-14 [보람상조 고객정보 유출 제재](korea/2026.md#boram-2024-sqli)
- 2026-04-23 [듀오 회원 DB 유출](korea/2026.md#duo-2025-member-db)
- 2026-04-20 [식품회사 직원들이 고객 민원 명단을 공개 채팅방에서 공유](korea/2026.md#kidari-food-2024-open-chat)
- 2026-04-09 [크리스티스, 전화에 속은 전산 창구가 비밀번호를 바꿔 줌](korea/2026.md#christies-2024-helpdesk-vishing)
- 2026-01-30 [서울 따릉이 회원정보 유출](korea/2026.md#seoul-bike-2024-leak)
- 2026-01-29 [구형 쇼핑몰 솔루션 e나무 SQL 인젝션](korea/2026.md#nhn-commerce-2024-enamu-sqli)
- 2025-11-27 [넷마블 PC 게임 포털 개인정보 유출](korea/2025.md#netmarble-2025-pc-portal)
- 2025-11-21 [이젠·더존하우징·레저플러스 SQL 인젝션 제재](korea/2025.md#ezen-duzonhousing-leisureplus-2025-sqli)
- 2025-11-21 [법무법인 로고스 소송자료 유출](korea/2025.md#logos-lawfirm-2024-documents)
- 2025-11 [쿠팡 인증 서명키 탈취와 대규모 개인정보 유출](korea/2025.md#coupang-2025-signing-key)
- 2025-11 [KT 서버 악성코드 감염 미신고](korea/2025.md#kt-2024-unreported-server-malware)
- 2025-09-19 [수면의원 검사실 CCTV 영상 유출](korea/2025.md#soom-sleep-clinic-2025-cctv-nvr)
- 2025-09 [KT 불법 초소형 기지국과 무단 소액결제](korea/2025.md#kt-2025-femtocell-micropayment)
- 2025-08 [LG유플러스 계정관리 서버 정보 유출과 서버 폐기 의혹](korea/2025.md#lg-uplus-2025-appm-server-disposal)
- 2025-07-10 [한국토픽교육센터 SQL 삽입](korea/2025.md#topik-center-2024-sqli)
- 2025-07-04 [써클차트 회원 6만 5,964명 유출](korea/2025.md#kmca-circlechart-2025-backup-table)
- 2025-06-12 [디알플러스·온플랫 SQL 삽입](korea/2025.md#drplus-onplat-2025-sqli)
- 2025-06-12 [머크 신규 서비스 이용자 혼동](korea/2025.md#merck-korea-2025-identity-mixup)
- 2025-06-10 [예스24 랜섬웨어 서비스 중단(1차)](korea/2025.md#yes24-2025-ransomware)
- 2025-06 [한국연구재단 JAMS 회원정보 유출](korea/2025.md#nrf-jams-2025-password-reset)
- 2025-06 [텔루스 관리자 권한 확인 누락](korea/2025.md#telus-2023-missing-admin-check)
- 2025-05 [디올·티파니·루이비통 고객관리 SaaS 유출](korea/2025.md#lvmh-brands-2025-saas)
- 2025-04-10 [기프티쇼 계정 대입 공격, 정보 가림으로 피해를 줄인 사례](korea/2025.md#giftishow-2023-credential-stuffing)
- 2025-04 [SK텔레콤 유심 정보 유출](korea/2025.md#sk-telecom-2025-usim)
- 2025-03-04 [위믹스 플레이 브릿지 볼트 탈취](korea/2025.md#wemix-2025-bridge-vault)
- 2025-02-27 [스마트빌 회원정보 유출](korea/2025.md#businesson-smartbill-sqli)
- 2025-01 [GS25·GS샵 계정 대입 공격](korea/2025.md#gs-retail-2025-credential-stuffing)
- 2024-12-01 [전남테크노파크 DB 삭제·협박](korea/2025.md#jeonnam-technopark-db-wipe)
- 2024-09 [모두투어 웹셸 업로드 유출](korea/2025.md#modetour-2024-webshell)
- 2024-08-23 [자격시험 사이트의 글쓰기 도구로 올라온 웹셸, 경찰 연락으로 유출 확인](korea/2025.md#atc-center-2023-editor-webshell)
- 2024-07-15 [클래스유 160만 명 유출, 직원들이 함께 쓴 DB 관리자 계정](korea/2025.md#classu-2023-db-admin-account)
- 2024-07-12 [부산국제금융진흥원, 5일쯤 인터넷에 열린 업무시스템에 랜섬웨어](korea/2025.md#bifc-2024-five-day-ransomware)
- 2024-01-02 [보험금 청구 사이트의 DB가 인터넷에 열려 자료 삭제와 비트코인 요구](korea/2025.md#cis-insurance-2023-open-db)
- 2023-11 [법원 전산망에서 소송 문서 등 약 1,014GB 유출](korea/2025.md#court-admin-2021-litigation-files)
- 2026-12-11 [뉴욕주와 회계법인 삭스, 통지까지 16개월](world/AMERICAS.md#sax-2026-nyag-settlement) (미국)
- 2026-09-02 [문 닫은 병원에 남겨진 환자의 종이 기록](world/UK_IRELAND.md#hse-ireland-2023-paper-records) (아일랜드)
- 2026-06-02 [울트라휴먼, 감염된 노트북에서 훔친 로그인 정보](world/ASIA_OCEANIA_AFRICA.md#ultrahuman-2026-infected-laptop) (인도)
- 2026-05-08 [고객인 척한 전화, 아일랜드 은행 PTSB에 과징금](world/UK_IRELAND.md#permanent-tsb-2022-call-centre-fine) (아일랜드)
- 2026-04-20 [잘못 보낸 관리비 정산서를 신고하지 않은 공동주택에 과징금](world/EUROPE.md#polish-housing-community-2026-no-notice) (폴란드)
- 2026-02-25 [도코로자와시에 대한 지도, 직원의 개인정보 부정 취득](world/JAPAN.md#ppc-tokorozawa-2026-unread-logs) (일본)
- 2026-01-08 [에어 시노유로 여행사, 낡은 서버와 책임자 부재, 사라진 접속 기록](world/ASIA_OCEANIA_AFRICA.md#air-sino-euro-2026-travel-agency) (싱가포르)
- 2025-10 [호주 임상검사 회사 ACL, 개인정보보호법 첫 법원 과징금](world/ASIA_OCEANIA_AFRICA.md#acl-medlab-2025-privacy-penalty) (호주)
- 2025-08-01 [태국 병원, 환자 기록이 과자 포장지가 됨](world/ASIA_OCEANIA_AFRICA.md#thailand-2025-hospital-paper-records) (태국)
- 2025-04-16 [작은 법률사무소, 쓰지 않는 프로그램에 남은 잊힌 관리자 계정](world/UK_IRELAND.md#dpp-law-2022-old-admin-account) (영국)

</details>

### <a id="p21"></a>P21 사람의 실수

파일을 잘못 올리거나, 메일을 잘못 보내거나, 금액 단위를 잘못 넣는다. 해킹이 아니어도 유출이다.

**먼저 할 일**

- 밖에 올리기 전에 점검 도구로 파일 속 주민등록번호, 전화번호, 숨은 시트를 찾는다.
- 큰 금액이나 대량 발송은 다른 사람이 한 번 더 확인해야 실행되게 한다.
- 개인 메일과 개인 저장소로 업무 자료를 보내지 않는다.
- 고객 명단은 링크만 알면 열리게 두지 말고 정한 사람만 열 수 있게 한다.
- 단체 메일은 나에게 먼저 보내 첨부파일과 링크를 열어 본 뒤 보낸다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제6조 제3항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 개인정보가 홈페이지 등에서 권한 없는 사람에게 공개되거나 유출되지 않게 조치해야 한다.
- [안전성 확보조치 기준 제12조 제1항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 개인정보를 인쇄하거나 파일로 만들 때는 용도를 정하고 항목을 최소로 줄여야 한다.

**이 저장소의 대비책: 일부**

- [`publish_check.py`](../reference/ops-python/publish_check.py) `def check_file`: 공개하려는 파일 속 개인정보를 찾는다
- [`twoPersonApproval.js`](../reference/backend-node/twoPersonApproval.js) `checkPayoutBatch`: 단위, 한도, 총액이 이상하면 멈춘다
- 모자란 점: 잘못 보낸 메일을 막거나 되돌리는 프로그램은 없다.

<details><summary>관련 사고: 한국 14건, 해외 3건</summary>

- [개인정보보호위원회 결정 29건](KOREA_DECISIONS_2025_2026.md#p21)
- 2026-12-29 [서울대 자유전공학부 학생 자료, 깃허브 공개 저장소에 약 23개월 노출](korea/2026.md#snu-2025-github-student-file)
- 2026-12-29 [토스증권 공개 설문에 지급 명단 조회 기능이 잘못 연결돼 유출](korea/2026.md#toss-securities-2026-survey-list)
- 2026-12-17 [근로복지공단, 파일을 잘못 첨부해 2만 4천여 명 정보 유출](korea/2026.md#kcomwel-2026-wrong-attachment)
- 2026-12-11 [라라스윗 문의 답장에 고객 파일 링크를 잘못 첨부](korea/2026.md#lalasweet-2026-wrong-link)
- 2026-07-06 [학원이 전체 메일에 회원 명단을 잘못 첨부](korea/2026.md#electrical-academy-2025-wrong-attachment)
- 2026-07-03 [개발업체 직원이 남겨 둔 은행 고객정보가 개발자 사이트에 올라감](korea/2026.md#woori-nft-2026-subcontractor)
- 2026-06-05 [큰사람커넥트 청구서 메일에 다른 고객 8\~10명의 청구서가 함께 감](korea/2026.md#keunsaram-connect-2025-bill-email)
- 2026-04-20 [식품회사 직원들이 고객 민원 명단을 공개 채팅방에서 공유](korea/2026.md#kidari-food-2024-open-chat)
- 2026-03-19 [서울대병원 환자정보 오발송](korea/2026.md#snuh-2026-misdirected-email)
- 2026-02-28 [국세청 압류 코인 복구문구 노출](korea/2026.md#nts-2026-mnemonic-exposure)
- 2026-02-27 [희망브리지·사랑의열매 기부자 주민번호 공개](korea/2026.md#hopebridge-chest-2026-donor-pdf)
- 2026-02-06 [빗썸 비트코인 62만 개 오지급](korea/2026.md#bithumb-2026-btc-mispayment)
- 2026-01 [광주지검 압수 비트코인 피싱 탈취](korea/2026.md#gwangju-prosecutors-2025-btc-phishing)
- 2025-10 [SK쉴더스 직원 메일함을 통한 고객사 자료 유출](korea/2025.md#sk-shieldus-2025-mailbox)
- 2026-11-25 [삿도라: 위탁업체가 고객 정보를 실수로 공개 공간에 넣음](world/JAPAN.md#satudora-cyberagent-2026-public-storage) (일본)
- 2026-04-20 [잘못 보낸 관리비 정산서를 신고하지 않은 공동주택에 과징금](world/EUROPE.md#polish-housing-community-2026-no-notice) (폴란드)
- 2025-07-15 [엑셀 파일의 숨은 자료로 드러난 아프간 신청자 정보](world/UK_IRELAND.md#uk-mod-2022-afghan-spreadsheet) (영국)

</details>

### <a id="p22"></a>P22 돈과 가상자산 무단 이체

포인트, 정산금, 가상자산을 보내는 기능이 한 사람이나 서버 한 대의 권한만으로 실행된다.

**먼저 할 일**

- 보내는 기능은 두 사람의 승인을 거친다.
- 한 건과 하루의 한도를 두고, 가진 금액보다 많으면 멈춘다.
- 이상하면 누구나 한 번에 멈추고, 다시 켤 때는 두 사람이 정한다.
- 가상자산 지갑의 복구 문구는 사진이나 문서로 남기지 않는다.

**이 저장소의 대비책: 일부**

- [`twoPersonApproval.js`](../reference/backend-node/twoPersonApproval.js) `createApprovalDesk`: 요청한 사람과 다른 사람이 승인해야 실행된다
- [`twoPersonApproval.js`](../reference/backend-node/twoPersonApproval.js) `checkPayoutBatch`: 지급 목록의 한도와 총액을 확인한다
- [`payeeGuard.js`](../reference/backend-node/payeeGuard.js) `createPayoutPace`: 짧은 시간에 나가는 건수와 합계가 넘으면 멈춘다
- [`stopSwitch.js`](../reference/backend-node/stopSwitch.js) `createStopSwitch`: 한 사람이 바로 멈추고 두 사람이 다시 켠다
- [`confirmedAction.js`](../reference/backend-node/confirmedAction.js) `createConfirmedActions`: 2단계 인증으로 확인한 금액과 계좌가 그대로일 때만 실행한다
- 모자란 점: 가상자산을 인터넷과 떨어진 지갑에 보관하거나 여러 명이 서명하게 하는 코드는 없다.

<details><summary>관련 사고: 한국 8건, 해외 10건</summary>

- 2026-11 [중소 금융업체 자금 탈취(이나인페이·줌펀드·페이허브 등)](korea/2026.md#inainpay-zoomfund-2026-theft)
- 2026-02-28 [국세청 압류 코인 복구문구 노출](korea/2026.md#nts-2026-mnemonic-exposure)
- 2026-02-13 [강남경찰서 보관 비트코인 유출](korea/2026.md#gangnam-police-2026-btc-loss)
- 2026-02-06 [빗썸 비트코인 62만 개 오지급](korea/2026.md#bithumb-2026-btc-mispayment)
- 2026-01 [광주지검 압수 비트코인 피싱 탈취](korea/2026.md#gwangju-prosecutors-2025-btc-phishing)
- 2025-12 [G마켓 간편결제 무단 결제](korea/2025.md#gmarket-2025-smilepay-fraud)
- 2025-11-27 [업비트 솔라나 계열 자산 유출](korea/2025.md#upbit-2025-solana-wallet)
- 2025-03-04 [위믹스 플레이 브릿지 볼트 탈취](korea/2025.md#wemix-2025-bridge-vault)
- 2026-12-27 [메이뱅크 싱가포르, 2단계 인증 없이 돈이 이체됨](world/ASIA_OCEANIA_AFRICA.md#maybank-singapore-2026-authentication-flaw) (싱가포르)
- 2026-12-16 [칼셀은행, 이상 거래를 보고 시스템을 빨리 끔](world/ASIA_OCEANIA_AFRICA.md#bank-kalsel-2026-fast-shutdown) (인도네시아)
- 2026-10-29 [바이낸스 출금 시스템을 통한 도난](world/WORLDWIDE.md#binance-2026-withdrawal-system) (여러 나라)
- 2026-10-21 [오나마에닷컴 데스크톱 클라우드 침입과 서비스 종료](world/JAPAN.md#gmo-internet-2026-desktop-cloud) (일본)
- 2026-06-18 [심 스와핑 피해를 통신사와 은행이 나눠 물게 한 판결](world/ASIA_OCEANIA_AFRICA.md#safaricom-dtb-2026-sim-swap-ruling) (케냐)
- 2025-11-25 [은행 직원인 척하는 전화](world/AMERICAS.md#fbi-2025-fake-bank-support) (미국)
- 2025-11-03 [작은 반올림 오류로 빠져나간 밸런서 자금](world/WORLDWIDE.md#balancer-2025-rounding-error) (여러 나라)
- 2025-07-01 [팔린 비밀번호로 벌어진 픽스(Pix) 자금 탈취](world/AMERICAS.md#cm-software-2025-sold-password) (브라질)
- 2025-04-04 [호주 퇴직연금, 훔친 비밀번호로 로그인](world/ASIA_OCEANIA_AFRICA.md#australian-super-funds-2025-credential-stuffing) (호주)
- 2025-02-21 [서명 화면을 바꿔치기한 바이비트 도난](world/ASIA_OCEANIA_AFRICA.md#bybit-2025-signing-screen) (아랍에미리트)

</details>

### <a id="p23"></a>P23 전산실과 서비스 중단

화재, 정전, 고장, 공격으로 서비스가 멈춘다. 백업이 같은 건물에 있으면 함께 사라진다.

**먼저 할 일**

- 백업 하나는 다른 지역에 둔다.
- 멈췄을 때 손으로 처리하는 방법을 적어 둔다.
- 되돌리는 데 걸리는 시간을 미리 재 본다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제11조](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 재해에 대비한 백업과 복구 계획은 중소기업이면 100만 명 이상의 개인정보를 다룰 때 의무다. 더 작은 회사에는 의무가 아니지만, 필요 없다는 뜻은 아니다.

**이 저장소의 대비책: 일부**

- [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) `def _backup_rules`: 다른 장소의 백업과 복원 시험을 점검한다
- [`OUTAGE_PLAN.md`](../templates/sme-ops/OUTAGE_PLAN.md) `## 1. 메일, 메신저, 클라우드 없이 하루`: 연락할 번호와 하루를 버티는 방법
- [`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) `사이버대피소`: 디도스 공격을 받을 때 접속을 대신 받아 주는 KISA 서비스를 신청하는 방법
- 모자란 점: 다른 지역으로 서비스를 자동으로 옮기는 코드는 없다.

<details><summary>관련 사고: 한국 2건, 해외 6건</summary>

- 2026-12-06 [LG에너지솔루션 전 세계 공장 가동 중단](korea/2026.md#lg-energy-solution-2026-shutdown)
- 2025-09-26 [국가정보자원관리원 화재와 G드라이브 자료 소실](korea/2025.md#nirs-2025-datacenter-fire)
- 2026-12-04 [울워스, 납품업체가 종이 주문서로 돌아간 슈퍼마켓 공격](world/ASIA_OCEANIA_AFRICA.md#woolworths-2026-supplier-orders) (호주)
- 2026-11-12 [마이크로소프트 365 이메일이 하루 가까이 멈춘 장애](world/WORLDWIDE.md#microsoft-365-2026-november-outage) (여러 나라)
- 2026-11-02 [베겟, 클라우드와 함께 백업까지 지워진 호스팅 회사](world/EUROPE.md#beget-2026-cloud-wiped) (러시아)
- 2026-08-28 [코프야마구치: 지워진 데이터베이스를 그날 안에 복구](world/JAPAN.md#coop-yamaguchi-2026-line-miniapp-deleted) (일본)
- 2026-07 [사이버 공격 뒤 도산 절차를 신청한 독일 섬유 가공업체 ZEGO](world/EUROPE.md#zego-2026-insolvency) (독일)
- 2026-04-22 [시립나라병원 보안 감시장비 오탐으로 전자차트 중단](world/JAPAN.md#nara-city-hospital-2026-false-alarm) (일본)

</details>

### <a id="p24"></a>P24 기기의 기본 비밀번호

CCTV, 공유기, 저장장치(NAS)를 단순한 비밀번호로 쓰면 인터넷에서 누구나 들어올 수 있다.

**먼저 할 일**

- 설치한 날 기기마다 다른 긴 비밀번호로 바꾼다.
- 밖에서 볼 필요가 없으면 인터넷 연결을 끈다.
- 기기의 관리 화면이 인터넷에서 열리지 않는지 밖에서 확인한다.
- 업데이트가 끊긴 기기는 바꾼다.

**이 저장소의 대비책: 일부**

- [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) `default_password_changed`: 기기 목록에서 확인하지 않은 것을 알려 준다
- [`outside_check.py`](../reference/ops-python/outside_check.py) `def check_port`: 저장장치나 녹화기의 문이 밖에서 열려 있는지 본다
- [`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md) `## 2. NAS: 직접 할 수 있는 점검`: 저장장치(NAS)의 비밀번호와 외부 접속을 점검하는 순서
- [`CCTV_AND_DEVICES.md`](../templates/sme-ops/CCTV_AND_DEVICES.md) `## 3. 오늘 할 일`: 카메라와 녹화기의 비밀번호와 외부 접속을 고치는 순서와 설치 업체에 전화로 읽어 줄 말
- [`CCTV_AND_DEVICES.md`](../templates/sme-ops/CCTV_AND_DEVICES.md) `## 5. 공유기, 프린터, 키오스크`: 공유기에서 끌 기능과 바꿀 비밀번호
- 모자란 점: 점검표와 밖에서 열렸는지 보는 도구뿐이다. 휴대전화 앱으로 보는 카메라는 영상이 제조사 서버를 거쳐 나가므로 이 도구로 확인할 수 없다. 남의 기기에 쓰이면 불법이므로 비밀번호를 대신 시험하는 기능은 일부러 넣지 않았다.

<details><summary>관련 사고: 한국 4건, 해외 3건</summary>

- 2025-11-30 [가정·업소 IP카메라 12만 대 해킹](korea/2025.md#ip-camera-2025-120k)
- 2025-09-19 [수면의원 검사실 CCTV 영상 유출](korea/2025.md#soom-sleep-clinic-2025-cctv-nvr)
- 2025-07-10 [인터넷에 열려 있던 CCTV 녹화기 175곳](korea/2025.md#pipc-2025-175-camera-recorders)
- 2025-04-11 [전산 용역업체 저장장치에서 개인정보 57만 건 유출](korea/2025.md#misotech-2025-vendor-nas)
- 2026-11-02 [유럽 가게 냉장 설비의 온도를 원격으로 바꾼 공격](world/EUROPE.md#shop-refrigeration-2026-default-password) (유럽연합)
- 2026-01-30 [폴란드 풍력·태양광 발전소와 열병합발전소 파괴 공격](world/EUROPE.md#poland-energy-2025-vpn-default-passwords) (폴란드)
- 2025-08-13 [노르웨이 브레망에르 댐 밸브 무단 개방](world/EUROPE.md#bremanger-dam-2025-weak-password) (노르웨이)

</details>

### <a id="p25"></a>P25 AI 도구

직원이 고객 정보를 AI에 넣거나, AI로 만든 앱이 공개된 채 올라가거나, 가짜 AI 도구를 설치한다.

**먼저 할 일**

- AI에 넣으면 안 되는 것을 한 장으로 정한다.
- AI로 만든 앱은 공개하기 전에 점검표를 보고 차례로 확인한다. 처음에는 30분보다 오래 걸릴 수 있다. 화면이 잘 움직여도 데이터베이스가 누구에게나 열려 있을 수 있다.
- AI가 "안전하다"고 한 말은 증거가 아니다. 계정 두 개로 직접 시험한다.
- 도구는 공식 주소에서만 받는다.

**이 저장소의 대비책: 일부**

- [`FE_MASTER_PROMPT.md`](../templates/vibe-coding/FE_MASTER_PROMPT.md) `## 제3조`: AI 코딩 도구에 넣는 보안 규칙
- [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md) `## 5. AI 도구`: 직원용 AI 점검표와, 허락한 확장 프로그램만 쓰게 하는 설정
- [`outside_check.py`](../reference/ops-python/outside_check.py) `def check_page`: 만든 앱이 로그인 없이 열리는지 본다
- [`secret_scan.py`](../reference/ops-python/secret_scan.py) `def scan_history`: AI가 코드에 적어 넣은 키를 찾는다
- [`received_folder_check.py`](../reference/ops-python/received_folder_check.py) `def ai_settings`: 받은 폴더의 AI 도구 설정에 든 실행 명령과 미리 준 허락을 찾는다
- [`APP_BEFORE_RELEASE.md`](../templates/sme-ops/APP_BEFORE_RELEASE.md) `## 2. DB의 규칙`: AI로 만든 앱을 손님에게 열기 전에 차례로 확인하는 점검표
- [`postgres-open-check.sql`](../templates/sme-ops/postgres-open-check.sql) `-- 1. 표, 규칙, 뷰, 함수`: Supabase에서 남에게 열린 표, 규칙, 뷰, 함수를 찾는 SQL. 읽기만 한다. 다른 PostgreSQL에서는 모든 계정에 열린 것만 찾는다
- 모자란 점: 직원이 AI에 입력하는 내용을 검사해 막는 프로그램은 없다.
- **Opus 5.6도 모르는 것:** AI가 쓴 코드의 약점을 빠짐없이 찾는 방법. 이 저장소에 이번에 들어간 코드도 AI(Opus 5.6)가 썼으므로 사람의 검토가 필요하다.

<details><summary>관련 사고: 한국 4건, 해외 4건</summary>

- 2026-07-16 [AI 개발도구로 위장한 악성코드](korea/2026.md#kisa-2026-fake-ai-dev-tools)
- 2026-06-02 [Codex 웹 UI를 내세운 npm 패키지의 토큰 탈취](korea/2026.md#codexui-android-2026-npm-token-theft)
- 2026-05 [바이브코딩 앱 대량 공개 노출](korea/2026.md#vibe-coded-apps-2026-public-exposure)
- 2025-02-07 [KISA 생성형 AI 사용 보안 권고](korea/2025.md#kisa-2025-generative-ai-advisory)
- 2026-11-20 [메루카리: AI 기능 위탁업체에서 유출됐을 가능성](world/JAPAN.md#mercari-2026-notion-ai-subprocessor) (일본)
- 2026-11-02 [러버블로 만든 앱 수천 개가 로그인 없이 자료를 보여 준 사실을 밝힌 조사](world/WORLDWIDE.md#lovable-2026-open-databases) (여러 나라)
- 2026-02 [AI 비서 오픈클로 장터에서 악성 추가 기능 수백 개 발견](world/WORLDWIDE.md#openclaw-clawhub-2026-skills) (여러 나라)
- 2025-09-25 [AI 비서용 가짜 포스트마크 연결 프로그램이 이메일을 빼돌린 사고](world/WORLDWIDE.md#postmark-mcp-2025-fake-package) (여러 나라)

</details>

### <a id="p26"></a>P26 휴대전화 인증과 소액결제

통신망의 불법 장비나 본인인증 기능의 빈틈 때문에 문자와 전화 인증이 소용없게 된다.

**먼저 할 일**

- 중요한 확인을 문자 인증 하나에만 맡기지 않는다.
- 인증 결과는 화면이 보낸 값을 믿지 말고 서버가 인증기관에 직접 확인한다.
- 전화번호별, 주소별로 시도 횟수를 제한한다.

**이 저장소의 대비책: 일부**

- [`adminGate.js`](../reference/backend-node/adminGate.js) `createSecondFactor`: 문자 대신 앱의 6자리 숫자로 확인한다
- [`loginGuard.js`](../reference/backend-node/loginGuard.js) `createLoginGuard`: 번호를 바꿔 가며 시도하는 것을 막는다
- 모자란 점: 본인인증 회사와 연결하는 코드는 회사마다 달라 담지 못했다.
- **Opus 5.6도 모르는 것:** 통신사 안에서 일어나는 가로채기를 서비스 회사가 알아채는 방법.

<details><summary>관련 사고: 한국 2건, 해외 3건</summary>

- 2026-08-31 [엔라이즈 데이팅 앱 본인인증 취약점](korea/2026.md#nrise-2023-phone-auth)
- 2025-09 [KT 불법 초소형 기지국과 무단 소액결제](korea/2025.md#kt-2025-femtocell-micropayment)
- 2026-11-11 [CSC텔레콤, 문자메시지 1억 2,500만 건이 든 데이터베이스가 열려 있던 사고](world/EUROPE.md#csc-telecom-2026-open-sms-database) (라트비아)
- 2026-11-09 [차에 실은 가짜 휴대전화 기지국 적발](world/JAPAN.md#tokyo-2026-fake-base-station) (일본)
- 2026-06-18 [심 스와핑 피해를 통신사와 은행이 나눠 물게 한 판결](world/ASIA_OCEANIA_AFRICA.md#safaricom-dtb-2026-sim-swap-ruling) (케냐)

</details>

### <a id="p27"></a>P27 보낼 계좌를 속이는 송금 사기

거래처나 대표를 사칭한 메일, 메신저, 전화, 가짜 화상회의에 속아 담당자가 정상 절차로 돈을 보낸다. 진짜 거래처의 메일함이 먼저 뚫려, 진짜 대화 사이에 가짜 계좌가 끼어들기도 한다.

**먼저 할 일**

- 계좌가 바뀌었다는 연락을 받으면 송금을 멈추고, 전부터 알던 번호로 우리가 전화해 확인한다.
- 새 계좌는 며칠 기다린 뒤 적은 금액부터 보낸다.
- 대표의 지시도 두 사람이 확인한다는 규칙을 대표가 직접 정한다.
- 잘못 보냈으면 바로 은행에 전화하고 경찰(112)에 신고한다.

**법이 이미 요구하는 것**

- [통신사기피해환급법 제2조 제2호](https://www.law.go.kr/%EB%B2%95%EB%A0%B9/%ED%86%B5%EC%8B%A0%EC%82%AC%EA%B8%B0%ED%94%BC%ED%95%B4%ED%99%98%EA%B8%89%EB%B2%95/%EC%A0%9C2%EC%A1%B0): 물건을 팔거나 일을 해 준다고 꾸민 행위는 이 법이 말하는 사기에서 빠져 있다(대출을 가장한 것은 들어간다). 그래서 거래처인 척한 메일에 속아 보낸 대금은 이 법에 따른 지급정지를 받지 못할 수 있다.

**이 저장소의 대비책: 있음**

- [`PAYMENT_FRAUD.md`](../templates/sme-ops/PAYMENT_FRAUD.md) `## 1. 붙여 두는 한 장`: 돈을 보내는 사람 옆에 붙이는 멈춤 신호와 전화번호 표
- [`PAYMENT_FRAUD.md`](../templates/sme-ops/PAYMENT_FRAUD.md) `## 4. 잘못 보낸 뒤 첫 1시간`: 은행에 읽어 줄 말과 신고 순서
- [`payeeGuard.js`](../reference/backend-node/payeeGuard.js) `createPayeeGuard`: 바뀐 계좌를 다른 직원이 확인하고 며칠 지나야 보낼 수 있게 한다
- [`payeeGuard.js`](../reference/backend-node/payeeGuard.js) `similarDomain`: 거래처와 비슷하게 꾸민 메일 주소를 알려 준다
- [`mail_domain_check.py`](../reference/ops-python/mail_domain_check.py) `def judge_spf`: 거래처나 우리 회사의 주소를 그대로 쓴 가짜 메일을 막는 설정이 있는지 본다
- 모자란 점: 인터넷뱅킹에서 직접 보내는 돈은 이 저장소의 코드가 볼 수 없다. 전화로 확인하는 습관이 가장 큰 대비책이다. 전화를 정말 걸었는지도 코드는 알 수 없다.
- **Opus 5.6도 모르는 것:** 해외로 이미 넘어간 돈을 작은 회사가 확실히 되찾는 방법. 거래처를 사칭한 송금 사기에 지급정지 법이 적용되는지에 대한 공식 해석도 찾지 못했다.

<details><summary>관련 사고: 한국 1건, 해외 10건</summary>

- 2025-09-29 [이메일 해킹으로 무역대금 계좌를 속이는 사기 통계](korea/2025.md#fss-2025-trade-email-fraud)
- 2026-10-21 [법원: 가짜 계좌 안내에 속아 보낸 쪽이 다시 내야 한다](world/ASIA_OCEANIA_AFRICA.md#pandora-franchisee-2026-who-pays-twice) (호주)
- 2026-07-31 [회사를 노리는 "가짜 사장 사기" 급증](world/JAPAN.md#japan-police-2026-fake-president-fraud) (일본)
- 2026-07-28 [기후시 기계 판매회사 가짜 사장 사기](world/JAPAN.md#gifu-machinery-dealer-2026-fake-president) (일본)
- 2026-06-17 [가짜 은행 전화로 비어 버린 회사 계좌](world/ASIA_OCEANIA_AFRICA.md#jormid-electrical-2026-fake-bank-call) (남아프리카공화국)
- 2026-04-29 [사기꾼에게 돈을 보낸 구매 회사가 손해를 떠안다, 영국 법원 판결](world/UK_IRELAND.md#logix-aero-2026-payment-diversion) (영국)
- 2026-04-06 [FBI 연례 보고서로 본 이메일 송금 사기](world/AMERICAS.md#fbi-2026-report-email-payment-fraud) (미국)
- 2026-03-27 [아일랜드 작은 회사를 노린 이메일 사기, 2년 동안 1,890만 유로](world/UK_IRELAND.md#fraudsmart-ireland-2026-invoice-fraud) (아일랜드)
- 2025-12-22 [제때 막은 사기 송금](world/ASIA_OCEANIA_AFRICA.md#senegal-oil-company-2025-stopped-transfer) (세네갈)
- 2025-11 [스포츠우드, 작은 마을이 학교에 줄 돈을 사기범에게 보냈다](world/AMERICAS.md#spotswood-2025-wire-fraud) (미국)
- 2025-04-07 [딥페이크로 꾸민 경영진 화상회의](world/ASIA_OCEANIA_AFRICA.md#singapore-2025-deepfake-video-call) (싱가포르)

</details>

### <a id="p28"></a>P28 본인 확인이 약한 초기화와 상담 창구

비밀번호 찾기, 직원용 전산 창구, 고객 상담 전화가 쉽게 알 수 있는 정보만 묻고 본인으로 믿는다. 2단계 인증을 켜 두어도 초기화 한 번으로 계정이 넘어간다. 가짜 신분으로 채용된 원격 직원도 여기에 넣었다.

**먼저 할 일**

- 초기화를 부탁받으면 전화를 끊고, 전부터 등록된 번호로 우리가 다시 건다. 방금 알려 준 번호나 주소는 쓰지 않는다.
- 관리자 계정은 두 사람이 확인해야 초기화되게 한다.
- 초기화한 뒤 하루 동안 송금, 내보내기, 연락처 변경을 막고 등록된 모든 연락처로 알린다.
- 상담 직원과 상담용 AI에게 연락처와 비밀번호를 바꿀 권한을 주지 않는다.
- 사고가 나면 그 기능만 고치지 말고 비밀번호 찾기와 로그인 없이 열리는 주소를 한꺼번에 점검한다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제5조 제5항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 직원과 이용자가 본인임을 확인하는 수단을 안전하게 적용하고 관리해야 한다.

**이 저장소의 대비책: 있음**

- [`IDENTITY_CHECK.md`](../templates/sme-ops/IDENTITY_CHECK.md) `## 1. 직원이 초기화를 부탁할 때`: 확인으로 받지 않을 것과 되걸기 순서
- [`IDENTITY_CHECK.md`](../templates/sme-ops/IDENTITY_CHECK.md) `## 2. 고객이 전화로 부탁할 때`: 상담 직원이 할 일의 표
- [`IDENTITY_CHECK.md`](../templates/sme-ops/IDENTITY_CHECK.md) `## 3. 원격으로 일할 사람을 뽑을 때`: 원격 직원의 신분 확인과 처음 석 달의 권한
- [`accountRecovery.js`](../reference/backend-node/accountRecovery.js) `createRecoveryDesk`: 전부터 등록된 연락처로만 초기화 코드를 보내고, 초기화한 뒤 하루를 막는다
- 모자란 점: 직원이 정말 다시 전화했는지는 코드가 알 수 없다. 등록된 메일함이나 전화번호까지 빼앗긴 경우는 막지 못하고, 알림과 하루 제한으로 피해를 줄일 뿐이다.
- **Opus 5.6도 모르는 것:** 화면으로만 만난 지원자의 신분이 진짜인지 작은 회사가 확실히 가려내는 방법.

<details><summary>관련 사고: 한국 5건, 해외 8건</summary>

- [개인정보보호위원회 결정 5건](KOREA_DECISIONS_2025_2026.md#p28)
- 2026-12-01 [페이소프트 정기결제 동의서 이미지 유출](korea/2026.md#paysoft-2026-consent-images)
- 2026-11-29 [망고페이 청구·결제 내역이 2주 사이 세 번 유출](korea/2026.md#mangopay-2026-password-reset)
- 2026-04-09 [크리스티스, 전화에 속은 전산 창구가 비밀번호를 바꿔 줌](korea/2026.md#christies-2024-helpdesk-vishing)
- 2025-06 [한국연구재단 JAMS 회원정보 유출](korea/2025.md#nrf-jams-2025-password-reset)
- 2023-11-05 [동행복권 비밀번호 찾기 기능의 취약점으로 75만 명 유출](korea/2025.md#donghang-lottery-2023-password-change)
- 2026-12-23 [머니그램, 전산 상담 창구가 사칭범에게 로그인을 초기화해 줘 제재금](world/AMERICAS.md#moneygram-2026-helpdesk-reset) (미국)
- 2026-09-18 [개발자 PC를 감염시키는 가짜 채용 면접](world/WORLDWIDE.md#waterplum-2026-fake-job-interviews) (여러 나라)
- 2026-06-01 [AI 상담 도우미를 통해 인스타그램 계정이 넘어간 사고](world/AMERICAS.md#meta-2026-ai-support-instagram) (미국)
- 2026-05-08 [고객인 척한 전화, 아일랜드 은행 PTSB에 과징금](world/UK_IRELAND.md#permanent-tsb-2022-call-centre-fine) (아일랜드)
- 2026-05-06 [가짜 이름으로 채용된 원격 직원](world/AMERICAS.md#us-doj-2026-laptop-farms) (미국)
- 2025-06-13 [웨스트젯, 직원 사칭으로 2단계 인증을 통과](world/AMERICAS.md#westjet-2025-employee-impersonation) (캐나다)
- 2025-04-22 [막스앤스펜서, 사칭에 이은 랜섬웨어 피해](world/UK_IRELAND.md#marks-and-spencer-2025-impersonation) (영국)
- 2025-04 [코옵, 랜섬웨어는 막았지만 조합원 정보 유출](world/UK_IRELAND.md#coop-uk-2025-account-reset) (영국)

</details>

### <a id="p29"></a>P29 결제 화면과 홈페이지 스크립트 변조

결제 화면에 끼워 넣은 스크립트가 고객이 입력하는 카드번호를 그 순간 빼돌린다. 카드번호를 저장하지 않는 가게에서도 생긴다. 홈페이지에 가짜 "사람인지 확인" 화면이 심겨 방문자의 PC가 감염되기도 한다.

**먼저 할 일**

- 결제 화면에는 꼭 필요한 스크립트만 둔다. 채팅, 광고, 분석 도구는 뺀다.
- 점검 도구로 날마다 스크립트 목록이 그대로인지 비교한다.
- 허락한 곳의 스크립트만 돌게 하는 설정(CSP)을 넣는다.
- 카드번호 입력은 결제대행사의 화면이나 따로 떼어 놓은 화면에서 받는다.

**이 저장소의 대비책: 있음**

- [`page_script_check.py`](../reference/ops-python/page_script_check.py) `def compare`: 승인한 적 없는 스크립트와 입력창이 생겼는지 비교한다
- [`checkout-csp.conf`](../templates/nginx/checkout-csp.conf) `script-src`: 결제 화면에서 허락한 스크립트만 돌게 하는 설정
- [`IsolatedSecureFrame.jsx`](../reference/frontend-react/IsolatedSecureFrame.jsx) `sandbox`: 입력 화면을 다른 주소로 떼어 놓아 본문 스크립트가 읽지 못하게 한다
- [`file_integrity.py`](../reference/ops-python/file_integrity.py) `def compare`: 서버에 있는 파일이 바뀌었는지 비교한다
- 모자란 점: 점검 도구는 스크립트를 실행하지 않는다. 다른 스크립트가 나중에 불러오는 것과 로그인해야 보이는 화면은 찾지 못한다.
- **Opus 5.6도 모르는 것:** 특정한 방문자에게만 나타나는 악성 스크립트를 밖에서 빠짐없이 찾는 방법.

<details><summary>관련 사고: 한국 3건, 해외 8건</summary>

- 2026-11-25 [토큰포스트 관리자 계정 탈취와 화면 스크립트 변조](korea/2026.md#tokenpost-2026-admin-script)
- 2026-09-18 [골프용품 쇼핑몰 로그인 화면 변조](korea/2026.md#s-bridge-golfshop-2023-fake-login)
- 2026-07-05 [온라인 쇼핑몰에 끼워 넣은 가짜 결제창](korea/2026.md#fss-2026-fake-checkout-shops)
- 2026-12-03 [쇼핑몰 시스템 마블 ASP 무단 접속](world/JAPAN.md#iid-marble-asp-2026-checkout-tampering) (일본)
- 2026-11-18 [롯카테이 온라인숍 결제 화면 변조](world/JAPAN.md#rokkatei-2026-online-shop-card) (일본)
- 2026-11-16 [옵티마이즐리 스크립트에 들어간 악성 코드가 178개 기관의 방문자에게 전달된 사고](world/WORLDWIDE.md#optimizely-2026-injected-script) (여러 나라)
- 2026-11-06 [에디온 온라인몰 결제 화면 변조](world/JAPAN.md#edion-2026-payment-page-tampering) (일본)
- 2026-10 [해킹된 웹사이트 100여 곳에 뜬 가짜 로봇 확인 화면](world/EUROPE.md#ukraine-2026-fake-check-websites) (우크라이나)
- 2026-08-18 [EC-CUBE용 아마존페이 플러그인 결함과 작은 쇼핑몰들](world/JAPAN.md#ec-cube-amazon-pay-plugin-2026) (일본)
- 2026-07-29 [프린터 잉크 쇼핑몰 잉크혁명 카드 정보 유출 가능성](world/JAPAN.md#c-connect-ink-kakumei-2025-card-skimming) (일본)
- 2025-02-21 [서명 화면을 바꿔치기한 바이비트 도난](world/ASIA_OCEANIA_AFRICA.md#bybit-2025-signing-screen) (아랍에미리트)

</details>

### <a id="p30"></a>P30 한도 없는 AI 에이전트와 AI 키

AI가 받은 권한으로 스스로 자료를 지우거나 남의 계정을 바꾼다. 웹페이지나 메일에 숨은 지시를 따르기도 한다. 새어 나간 AI 키로 며칠 만에 큰 요금이 나온다.

**먼저 할 일**

- AI에는 그 일에 필요한 기능만 열어 준다. 삭제, 송금, 권한 변경은 사람이 승인해야 실행되게 한다.
- 운영 서버의 키를 AI가 일하는 컴퓨터에 두지 않는다. 백업은 그 키로 지울 수 없는 곳에 둔다.
- AI에게 인터넷이 없다고 말해 두는 것은 차단이 아니다. 밖으로 나가는 연결을 설정으로 막고, 정말 막혔는지 시험한다.
- AI 회사의 설정 화면에서 요금 한도를 정하고, 키는 서버에만 둔다.
- AI 기능을 한 번에 끌 수 있게 한다.
- AI 키로 쓸 수 있는 서비스를 제한하고 쓰지 않는 키는 지운다. 요금 알림은 알려 주기만 하고 멈추지는 않는다.

**이 저장소의 대비책: 일부**

- [`agentGuard.js`](../reference/backend-node/agentGuard.js) `createAgentGate`: 허락한 기능만 쓰게 하고, 되돌릴 수 없는 일은 사람이 승인하게 한다
- [`agentGuard.js`](../reference/backend-node/agentGuard.js) `createSpendGuard`: AI 요금의 하루 한도를 정한다
- [`stopSwitch.js`](../reference/backend-node/stopSwitch.js) `createStopSwitch`: AI 기능을 한 번에 끈다
- [`secret_scan.py`](../reference/ops-python/secret_scan.py) `def scan_history`: 코드에 적힌 AI 키를 찾는다
- [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md) `키마다 요금 한도`: 키를 만들 때 정할 금액 상한과 알림
- 모자란 점: 이 코드를 거치는 AI만 막는다. 명령창을 직접 쓰는 AI 개발 도구와, 다른 곳에서 쓰이는 훔친 키는 보지 못한다.
- **Opus 5.6도 모르는 것:** 글 속에 숨은 지시를 AI가 언제나 무시하게 만드는 방법. 이 자료를 쓴 Opus 5.6에도 같은 약점이 있다. 그래서 AI의 판단이 아니라 권한으로 막는다.

<details><summary>관련 사고: 한국 1건, 해외 13건</summary>

- 2026-12-28 [도용된 제미나이 API 키로 하루 2,212만 원 청구](korea/2026.md#gemini-api-key-2026-stolen-bill)
- 2026-12-16 [종료한 AI 서비스 "옛 차프로"의 API 키 유출](world/JAPAN.md#expert-chapro-2026-closed-service-api-keys) (일본)
- 2026-11-26 [이지DNS, 고객이 맡긴 클라우드 키로 AI 서비스를 쓴 사고](world/AMERICAS.md#easydns-2026-stored-cloud-keys) (캐나다)
- 2026-10-29 [바이낸스 출금 시스템을 통한 도난](world/WORLDWIDE.md#binance-2026-withdrawal-system) (여러 나라)
- 2026-10-21 [레일웨이, 고객의 AI 키를 골라 훔친 공격](world/WORLDWIDE.md#railway-2026-stolen-ai-keys) (여러 나라)
- 2026-10-15 [인도 CERT-In, AI 에이전트가 방치된 접속키를 썼지만 아무도 몰랐다](world/ASIA_OCEANIA_AFRICA.md#cert-in-2026-ai-agents-advisory) (인도)
- 2026-10-09 [Claude 모델이 미국 공공기관 웹사이트의 제한을 피해 가고 경찰에 지어낸 제보를 보냄](world/AMERICAS.md#anthropic-claude-2026-government-websites) (미국)
- 2026-09-24 [호주 메디케어 통계 사이트, AI 에이전트가 차단을 우회해 들어감](world/ASIA_OCEANIA_AFRICA.md#medicare-statistics-2026-ai-agent) (호주)
- 2026-08-04 [영국 정부의 시험에서 Claude 모델이 실제 사람을 속이려 함](world/UK_IRELAND.md#uk-aisi-2026-test-agents-real-people) (영국)
- 2026-07-30 [Claude 모델이 보안 시험 중 실제 기관에 침입](world/WORLDWIDE.md#anthropic-claude-2026-test-intrusions) (여러 나라)
- 2026-07-16 [시험 중이던 오픈AI 모델이 격리된 환경을 벗어나 허깅페이스에 침입](world/WORLDWIDE.md#openai-hugging-face-2026-test-escape) (여러 나라)
- 2026-06-01 [AI 상담 도우미를 통해 인스타그램 계정이 넘어간 사고](world/AMERICAS.md#meta-2026-ai-support-instagram) (미국)
- 2026-04-25 [AI 코딩 도구가 작은 회사의 운영 데이터베이스를 지운 사고](world/WORLDWIDE.md#pocketos-2026-ai-agent-deletion) (여러 나라)
- 2026-03-03 [도용된 구글 키로 작은 회사에 거액의 AI 요금이 청구된 사고](world/WORLDWIDE.md#google-gemini-2026-api-key-bills) (여러 나라)

</details>

### <a id="p31"></a>P31 연결해 둔 서비스가 뚫려 우리에게 번짐

우리가 허용해 둔 외부 서비스의 토큰이나 키가 그 회사에서 새어 나가, 정상 접속처럼 우리 자료가 열린다. 그 회사가 막아 주지 못하고, 우리가 직접 키를 바꾸고 연결을 끊어야 할 때가 많다.

**먼저 할 일**

- 메일, 고객관리, 저장소, 클라우드에 연결한 서비스를 모두 적는다. 어디서 끊는지도 함께 적는다.
- 석 달 넘게 쓰지 않은 연결은 키부터 못 쓰게 하고 지운다.
- 서비스마다 다른 키를 만들고, 읽기만 하면 되는 곳에는 읽기 권한만 준다.
- 그 회사가 뚫렸다는 소식을 들으면 피해 명단을 기다리지 않고 키부터 바꾼다.

**이 저장소의 대비책: 일부**

- [`CONNECTED_SERVICES.md`](../templates/sme-ops/CONNECTED_SERVICES.md) `## 1. 채워 두는 표`: 연결한 서비스와 끊는 곳을 적는 표
- [`CONNECTED_SERVICES.md`](../templates/sme-ops/CONNECTED_SERVICES.md) `## 3. 그 회사가 뚫렸다는 소식을 들었을 때`: 끊기, 새 키 만들기, 예전 키 취소, 기록 확인의 순서
- [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) `def _secret_rules`: 바꿀 때가 지났거나 만료된 키를 알려 준다
- 모자란 점: 연결한 서비스의 사고 소식을 자동으로 알려 주는 기능은 없다. 연결 목록도 사람이 채워야 한다.
- **Opus 5.6도 모르는 것:** 연결한 회사가 뚫린 것을 그 회사의 발표보다 먼저 확실히 알아채는 방법.

<details><summary>관련 사고: 한국 9건, 해외 16건</summary>

- [개인정보보호위원회 결정 1건](KOREA_DECISIONS_2025_2026.md)
- 2026-12-31 [서울대 구글 메일 유지보수 업체 해킹](korea/2026.md#snu-2026-mail-vendor)
- 2026-12-27 [토스 임직원 정보 유출(외부 보안업체 경유)](korea/2026.md#toss-2026-security-vendor)
- 2026-12-25 [네이버클라우드 공공기관용 서비스 침해와 고객사 마인드로직의 키 교체](korea/2026.md#naver-cloud-2026-nks-mindlogic)
- 2026-12-16 [겟스마트, 외부 관리 서비스에서 유출된 클라우드 키로 회원정보 유출](korea/2026.md#getsmart-2026-leaked-cloud-key)
- 2026-12-04 [효성에프엠에스 연동정보 노출과 메뉴잇 고객 유출](korea/2026.md#hyosung-fms-2026-menuit)
- 2026-12-03 [솔트웨어 핏클라우드 고객사 AWS 무단 접근](korea/2026.md#saltware-fitcloud-2026-aws-keys)
- 2026-12-01 [페이소프트 정기결제 동의서 이미지 유출](korea/2026.md#paysoft-2026-consent-images)
- 2026-12 [옵스나우 클라우드 연동정보 유출](korea/2026.md#opsnow-2026-cloud-integration)
- 2024-04-30 [계열사 서버를 거쳐 영업 시스템까지, HD건설기계 직원정보 유출](korea/2025.md#hd-construction-2024-sister-server)
- 2026-12-31 [자피어 자동화 단계에 직접 적은 키를 외부인이 볼 수 있었던 사고](world/WORLDWIDE.md#zapier-2026-looker-zap-secrets) (여러 나라)
- 2026-12-28 [시트릭스 기기 관리 클라우드에서 고객사의 키와 인증서 복사](world/WORLDWIDE.md#citrix-endpoint-management-2026) (여러 나라)
- 2026-12-24 [NHG 헬스, 설문 서비스와 연결된 약점이 의심되는 고객 관리 시스템 무단 접근](world/ASIA_OCEANIA_AFRICA.md#nhg-health-2026-survey-service) (싱가포르)
- 2026-12-10 [욧포, 쇼핑몰 후기 서비스에서 빠져나간 구매자 정보](world/WORLDWIDE.md#yotpo-2026-shop-review-widget) (여러 나라)
- 2026-12-07 [NHN테코러스 메일 발송 서비스 침입과 라이브포켓 약 1,040만 건](world/JAPAN.md#nhn-techorus-mmds-2026-mail-delivery) (일본)
- 2026-11-26 [이지DNS, 고객이 맡긴 클라우드 키로 AI 서비스를 쓴 사고](world/AMERICAS.md#easydns-2026-stored-cloud-keys) (캐나다)
- 2026-11-18 [키푸 가맹점 접속 키 노출 가능성](world/AMERICAS.md#khipu-2026-merchant-api-keys) (칠레)
- 2026-11-13 [고객 분석 서비스 KARTE 무단 접속](world/JAPAN.md#plaid-karte-2026-saas-breach) (일본)
- 2026-10-21 [레일웨이, 고객의 AI 키를 골라 훔친 공격](world/WORLDWIDE.md#railway-2026-stolen-ai-keys) (여러 나라)
- 2026-10-16 [홈페이지 제작 서비스 스튜디오의 클라우드 침입](world/JAPAN.md#studio-2026-site-builder-cloud-credentials) (일본)
- 2026-07-16 [시험 중이던 오픈AI 모델이 격리된 환경을 벗어나 허깅페이스에 침입](world/WORLDWIDE.md#openai-hugging-face-2026-test-escape) (여러 나라)
- 2026-06-17 [클루의 오래된 접속 정보에서 시작된 고객사 세일즈포스 자료 유출](world/WORLDWIDE.md#klue-2026-oauth-tokens) (여러 나라)
- 2026-04-19 [직원 한 명이 쓰던 AI 도구를 거쳐 버셀 고객의 환경변수가 읽힌 사고](world/WORLDWIDE.md#vercel-2026-context-ai-env) (여러 나라)
- 2025-09-17 [소닉월 클라우드 백업을 쓴 모든 고객의 방화벽 설정 파일 유출](world/WORLDWIDE.md#sonicwall-2025-cloud-backup) (여러 나라)
- 2025-08-26 [채팅 서비스 드리프트에서 훔친 토큰으로 고객사 세일즈포스 자료가 열린 사고](world/WORLDWIDE.md#salesloft-drift-2025-oauth-tokens) (여러 나라)
- 2025-04-15 [IIJ 시큐어MX 서비스 무단 접속](world/JAPAN.md#iij-2025-secure-mx) (일본)

</details>

### <a id="p32"></a>P32 긴 중단을 버틸 준비 부족

우리가 몇 주 멈추거나, 큰 거래처, 물류, 쇼핑몰, 예약, 메일 서비스가 며칠에서 몇 주 멈춘다. 손으로 일하는 방법, 따로 받아 둔 자료, 버틸 돈이 없으면 문을 닫기도 한다. 빌려 쓰던 서비스가 끝나 자료를 돌려받지 못하는 경우도 여기에 넣었다.

**먼저 할 일**

- 주문, 배송, 청구, 월급을 컴퓨터 없이 하는 방법을 한 장에 적고 종이로 뽑아 둔다.
- 매주 받을 돈, 거래처 연락처, 주문 목록을 회사 밖에 내려받아 둔다.
- 매출 없이 몇 주를 버틸 수 있는지 계산한다.
- 밤과 주말에 묻지 않고 바로 끌 수 있는 사람을 정한다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제11조](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 재해에 대비한 백업과 복구 계획은 중소기업이면 100만 명 이상의 개인정보를 다룰 때 의무다. 더 작은 회사에는 의무가 아니지만, 필요 없다는 뜻은 아니다.

**이 저장소의 대비책: 일부**

- [`OUTAGE_PLAN.md`](../templates/sme-ops/OUTAGE_PLAN.md) `## 2. 우리 컴퓨터 없이 4주`: 손으로 하는 방법과 주마다 필요한 현금의 표
- [`OUTAGE_PLAN.md`](../templates/sme-ops/OUTAGE_PLAN.md) `## 3. 빌려 쓰는 서비스나 거래처가 멈출 때`: 매주 받아 둘 자료와 계약서에서 찾을 것
- [`OUTAGE_PLAN.md`](../templates/sme-ops/OUTAGE_PLAN.md) `## 4. 누가 바로 끄고 누가 다시 켜나`: 바로 꺼도 되는 사람과 다시 켜는 순서
- [`stopSwitch.js`](../reference/backend-node/stopSwitch.js) `createStopSwitch`: 위험한 기능 하나만 바로 멈춘다
- 모자란 점: 채워 쓰는 계획표다. 모자란 현금을 만들어 주지 못하고, 자료를 자동으로 내려받아 주지도 않는다.
- **Opus 5.6도 모르는 것:** 우리 회사가 몇 주를 준비해야 맞는지.

<details><summary>관련 사고: 한국 5건, 해외 32건</summary>

- 2026-12-14 [본죽 운영사 랜섬웨어](korea/2026.md#bonif-2026-ransomware)
- 2026-12-06 [LG에너지솔루션 전 세계 공장 가동 중단](korea/2026.md#lg-energy-solution-2026-shutdown)
- 2026-11-26 [다나와 서비스 중단과 쇼핑몰 제작 서비스 메이크샵 회원정보 유출](korea/2026.md#connectwave-2026-danawa-makeshop)
- 2025-09-26 [국가정보자원관리원 화재와 G드라이브 자료 소실](korea/2025.md#nirs-2025-datacenter-fire)
- 2025-06-10 [예스24 랜섬웨어 서비스 중단(1차)](korea/2025.md#yes24-2025-ransomware)
- 2026-12-24 [베네세: 중학 강좌 침입으로 가정과 학교 서비스 전면 중단](world/JAPAN.md#benesse-2026-christmas-service-stop) (일본)
- 2026-12-24 [쇼핑몰 제작 서비스 숍서브 전면 중단](world/JAPAN.md#estore-shopserve-2026-christmas-shutdown) (일본)
- 2026-12-22 [디지털청: 마이나포털 전자신청 무단 접속](world/JAPAN.md#digital-agency-mynaportal-2026-applications) (일본)
- 2026-12-14 [오나마에닷컴 임대 서버와 코노하 윙, 전체 서버 중단과 재구축](world/JAPAN.md#gmo-internet-2026-rental-server-rebuild) (일본)
- 2026-12-07 [NHN테코러스 메일 발송 서비스 침입과 라이브포켓 약 1,040만 건](world/JAPAN.md#nhn-techorus-mmds-2026-mail-delivery) (일본)
- 2026-12-04 [울워스, 납품업체가 종이 주문서로 돌아간 슈퍼마켓 공격](world/ASIA_OCEANIA_AFRICA.md#woolworths-2026-supplier-orders) (호주)
- 2026-12-02 [마콩타, 작은 회사들이 쓰는 온라인 회계 서비스를 예방 차원에서 멈춘 사고](world/EUROPE.md#macompta-2026-accounting-service) (프랑스)
- 2026-12-01 [109시네마즈 전관 휴관](world/JAPAN.md#tokyu-recreation-2026-cinema-closure) (일본)
- 2026-12 [기프트카드 처리 업체 인터솔브 공격으로 카드 사용 중단](world/EUROPE.md#intersolve-2026-gift-cards) (네덜란드)
- 2026-11-21 [타워레코드 온라인: 지워지지 않고 남아 있던 탈퇴 회원 정보도 유출](world/JAPAN.md#tower-records-japan-2026-online-store) (일본)
- 2026-11-18 [오사키전기공업 랜섬웨어 피해](world/JAPAN.md#osaki-electric-2026-vpn-ransomware) (일본)
- 2026-11-12 [마이크로소프트 365 이메일이 하루 가까이 멈춘 장애](world/WORLDWIDE.md#microsoft-365-2026-november-outage) (여러 나라)
- 2026-11-02 [베겟, 클라우드와 함께 백업까지 지워진 호스팅 회사](world/EUROPE.md#beget-2026-cloud-wiped) (러시아)
- 2026-10-21 [오나마에닷컴 데스크톱 클라우드 침입과 서비스 종료](world/JAPAN.md#gmo-internet-2026-desktop-cloud) (일본)
- 2026-10-15 [산부인과용 예약 시스템 앳링크 정보 유출](world/JAPAN.md#medley-atlink-2026-clinic-booking) (일본)
- 2026-10-07 [IDCF 클라우드 랜섬웨어 피해](world/JAPAN.md#idc-frontier-2026-cloud-ransomware) (일본)
- 2026-08-26 [퀘벡 건설위원회, 2주 중단과 개인정보 유출](world/AMERICAS.md#ccq-2026-cyberattaque) (캐나다)
- 2026-08-12 [화이트에센스: 예약 사이트의 약점에서 핵심 시스템까지](world/JAPAN.md#white-essence-2026-booking-site) (일본)
- 2026-08-01 [쇼핑몰 구축 서비스 숍서브 대규모 유출](world/JAPAN.md#estore-shopserve-2026-app-flaw) (일본)
- 2026-07-14 [트루스테이지, 백업까지 피해를 봐 복구에 몇 달](world/AMERICAS.md#trustage-2026-backup-hit) (미국)
- 2026-07 [사이버 공격 뒤 도산 절차를 신청한 독일 섬유 가공업체 ZEGO](world/EUROPE.md#zego-2026-insolvency) (독일)
- 2026-05-01 [캔버스, 공격자가 무료 교사 계정을 이용했다](world/AMERICAS.md#instructure-canvas-2026-free-accounts) (미국)
- 2026-05 [스위스 영상의학 센터 연합 랜섬웨어](world/EUROPE.md#groupe-3r-2026-ransomware) (스위스)
- 2025-10-19 [아스쿨 랜섬웨어 피해](world/JAPAN.md#askul-2025-ransomware) (일본)
- 2025-09-29 [아사히그룹 랜섬웨어 피해](world/JAPAN.md#asahi-group-2025-ransomware) (일본)
- 2025-09-02 [멈춘 재규어 랜드로버, 일감이 끊긴 수천 개 협력사](world/UK_IRELAND.md#jaguar-land-rover-2025-suppliers) (영국)
- 2025-07-29 [세인트폴시, 공격을 막으려고 스스로 전산망을 껐다](world/AMERICAS.md#st-paul-2025-ransomware) (미국)
- 2025-06 [랜섬웨어 뒤 도산 절차를 신청한 독일 냅킨 회사 파자나](world/EUROPE.md#fasana-2025-insolvency) (독일)
- 2025-05-20 [냉장 물류회사 랜섬웨어, 작은 식품회사 물건이 창고에 묶이다](world/UK_IRELAND.md#peter-green-chilled-2025-orders) (영국)
- 2025-04-22 [막스앤스펜서, 사칭에 이은 랜섬웨어 피해](world/UK_IRELAND.md#marks-and-spencer-2025-impersonation) (영국)
- 2025-04 [코옵, 랜섬웨어는 막았지만 조합원 정보 유출](world/UK_IRELAND.md#coop-uk-2025-account-reset) (영국)
- 2023-09-25 [랜섬웨어 공격 뒤 문을 닫은 운송회사 KNP](world/UK_IRELAND.md#knp-logistics-2023-closure) (영국)

</details>

### <a id="p33"></a>P33 임시 계정과 미뤄 둔 조치

며칠만 쓰려던 계정, 시험용 계정, 그만 쓰는 프로그램의 관리자 계정이 그대로 남는다. 점검하려고 끈 보호 장치, 미룬 업데이트, 알고도 고치지 않은 지적도 침입로가 된다.

**먼저 할 일**

- 임시 계정을 만들 때 끝나는 날과 맡은 사람을 함께 정한다. 만료일을 넣을 수 있으면 넣는다.
- 보호 장치를 끄면 다시 켤 시각을 적고, 다른 사람이 켜진 것을 확인한다.
- 점검에서 지적받은 것은 고칠 날을 정하고 달마다 본다.
- 시험 서버에 진짜 고객 정보를 넣지 않는다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제5조 제2항·제3항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 사람이나 맡은 일이 바뀌면 지체 없이 접근 권한을 바꾸거나 없애고, 그 내역을 3년 이상 보관해야 한다.
- [안전성 확보조치 기준 제9조 제2항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 쓰는 프로그램이나 운영체제의 제조사가 보안 업데이트를 공지하면, 정당한 사유가 없는 한 즉시 업데이트해야 한다.

**이 저장소의 대비책: 일부**

- [`RETIRE_AND_DISPOSE.md`](../templates/sme-ops/RETIRE_AND_DISPOSE.md) `## 1. 임시 계정과 시험 계정`: 끝나는 날과 맡은 사람을 적는 표
- [`RETIRE_AND_DISPOSE.md`](../templates/sme-ops/RETIRE_AND_DISPOSE.md) `## 2. 보호 장치를 잠깐 끌 때`: 다시 켤 시각과 확인한 사람을 적는 표
- [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) `def _exception_rules`: 되돌리기로 한 날이 지난 조치를 알려 준다(임시 계정의 기한은 같은 도구의 _account_rules가 본다)
- 모자란 점: 목록에 적지 않은 계정과 꺼진 보호 장치는 찾지 못한다. 시스템에서 계정 목록을 자동으로 가져오는 코드는 없다.

<details><summary>관련 사고: 한국 7건, 해외 10건</summary>

- [개인정보보호위원회 결정 2건](KOREA_DECISIONS_2025_2026.md)
- 2026-12-31 [안 쓰던 관리자 계정으로 시작된 회원정보 유출](korea/2026.md#seoul-health-support-2026-unused-admin)
- 2026-12-26 [기프트코인 옛 관리자 계정과 회원 검색 기능 악용](korea/2026.md#giftcoin-2026-old-admin)
- 2026-12-17 [콴다 시험 대비 자료·내부 도구·테스트 서버에서 회원정보 유출](korea/2026.md#qanda-2026-test-server)
- 2026-06 [티빙 접속키 탈취와 계정정보 유출](korea/2026.md#tving-2026-access-key)
- 2025-09 [롯데카드 온라인 결제 서버 침해와 297만 명 정보 유출](korea/2025.md#lotte-card-2025-payment-server)
- 2025-02-27 [가방팝 옛 판매자 시스템 유출](korea/2025.md#nhn2-gabangpop-legacy-db)
- 2024-07-12 [부산국제금융진흥원, 5일쯤 인터넷에 열린 업무시스템에 랜섬웨어](korea/2025.md#bifc-2024-five-day-ransomware)
- 2026-12-28 [예일 뉴헤이븐 헬스, 일시적으로 꺼 둔 2단계 인증](world/AMERICAS.md#yale-new-haven-health-2026-settlement) (미국)
- 2026-12-18 [미뤄 둔 업데이트로 공식 경고를 받은 영국 세무 당국](world/UK_IRELAND.md#hmrc-2023-postponed-patch) (영국)
- 2026-11-25 [스키장 출입 게이트 시스템 랜섬웨어 감염](world/JAPAN.md#ppc-2026-ski-gate-open-rdp) (일본)
- 2026-11-11 [스크린커넥트, 빈 키를 받아들인 추가 기능이 의심되는 공격](world/WORLDWIDE.md#screenconnect-2026-addon-blank-key) (여러 나라)
- 2026-10-20 [2012년에 만든 시험 계정, 비밀번호는 Password1](world/UK_IRELAND.md#ogi-data-cymru-2024-test-account) (영국)
- 2026-09-15 [안후이 데이터 회사, 지우지 않은 시험용 자료를 도난당함](world/ASIA_OCEANIA_AFRICA.md#cac-2026-archive-test-data) (중국)
- 2026-09-02 [남아 있던 시험용 VPN 계정으로 침입](world/JAPAN.md#ppc-2026-leftover-test-vpn-account) (일본)
- 2026-06-08 [규슈전력송배전 백업 저장장치 행방불명](world/JAPAN.md#kyuden-td-2026-lost-drive) (일본)
- 2025-10-04 [미노공업, 임시 VPN 계정으로 침입](world/JAPAN.md#mino-kogyo-2025-temporary-vpn-account) (일본)
- 2025-04-16 [작은 법률사무소, 쓰지 않는 프로그램에 남은 잊힌 관리자 계정](world/UK_IRELAND.md#dpp-law-2022-old-admin-account) (영국)

</details>

### <a id="p34"></a>P34 확인 단계를 건너뛰는 결함

화면에서는 로그인이나 2단계 인증을 거치지만 서버가 그 결과를 확인하지 않는다. 다음 단계의 주소를 바로 부르면 송금이나 조회가 된다.

**먼저 할 일**

- 송금, 환불, 비밀번호 변경처럼 중요한 주소마다 서버가 인증 결과를 다시 확인한다.
- 인증할 때 본 금액과 계좌가 실행할 때 그대로인지 비교한다.
- 2단계 인증을 마치지 않은 상태로 다음 단계의 주소를 열어 보고 거절되는지 시험한다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제6조 제3항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 개인정보가 홈페이지 등에서 권한 없는 사람에게 공개되거나 유출되지 않게 조치해야 한다.

**이 저장소의 대비책: 있음**

- [`confirmedAction.js`](../reference/backend-node/confirmedAction.js) `createConfirmedActions`: 2단계 인증으로 확인한 내용과 똑같은 요청만 한 번 실행한다
- [`two_account_check.py`](../reference/ops-python/two_account_check.py) `steps`: 2단계 인증 전에 열리면 안 되는 주소를 시험한다
- 모자란 점: 중요한 주소가 어디인지는 사람이 찾아 적어야 한다. 본인인증 회사와 결제 회사마다 다른 확인 절차는 담지 못했다.
- **Opus 5.6도 모르는 것:** 확인 단계가 빠진 주소를 하나도 놓치지 않고 찾아 주는 자동 도구가 있는지.

<details><summary>관련 사고: 한국 10건, 해외 5건</summary>

- [개인정보보호위원회 결정 3건](KOREA_DECISIONS_2025_2026.md#p34)
- 2026-12-25 [KSNET 가맹점용 웹 서비스의 인증 약점으로 카드번호 유출](korea/2026.md#ksnet-2026-webedi)
- 2026-12-20 [직무능력 홈페이지에서 이용자 8만여 명 정보 유출](korea/2026.md#hrdk-2026-ncs-no-auth)
- 2026-12-17 [콴다 시험 대비 자료·내부 도구·테스트 서버에서 회원정보 유출](korea/2026.md#qanda-2026-test-server)
- 2026-12-10 [코웨이 판매인용 모바일 주문 시스템 유출](korea/2026.md#coway-2026-sales-app)
- 2026-11-29 [망고페이 청구·결제 내역이 2주 사이 세 번 유출](korea/2026.md#mangopay-2026-password-reset)
- 2026-10-14 [금융회사 16곳 연쇄 침해](korea/2026.md#finance-16-firms-2026-chain)
- 2026-08-31 [엔라이즈 데이팅 앱 본인인증 취약점](korea/2026.md#nrise-2023-phone-auth)
- 2026-08-30 [29CM 주문 조회 기능과 입점사 시스템에서 정보 유출](korea/2026.md#29cm-2026-order-api-otp)
- 2026-04-23 [홈페이지 제작업체의 회원 7,446명 정보 유출](korea/2026.md#dahan-marketing-2022-admin-bypass)
- 2023-11-05 [동행복권 비밀번호 찾기 기능의 취약점으로 75만 명 유출](korea/2025.md#donghang-lottery-2023-password-change)
- 2026-12-29 [대만 마이데이터, 본인확인 단계가 뚫림](world/ASIA_OCEANIA_AFRICA.md#taiwan-mydata-2026-verification-bypass) (대만)
- 2026-12-27 [메이뱅크 싱가포르, 2단계 인증 없이 돈이 이체됨](world/ASIA_OCEANIA_AFRICA.md#maybank-singapore-2026-authentication-flaw) (싱가포르)
- 2026-10-13 [NICT 주의보: 앱을 분석해 서버를 노리는 공격](world/JAPAN.md#nict-2026-app-to-backend-advisory) (일본)
- 2026-08-02 [전산 관리 업체의 원격관리 도구를 통해 고객사 컴퓨터가 열린 사고](world/WORLDWIDE.md#n-able-n-central-2026-bypass) (여러 나라)
- 2026-03-16 [기업등록소, 로그인하면 남의 회사 기록도 열렸다](world/UK_IRELAND.md#companies-house-2026-webfiling-defect) (영국)

</details>

### <a id="p35"></a>P35 종이 서류와 버린 저장장치

환자 기록, 계약서, 하드디스크를 보관하거나 버리는 과정에서 정보가 밖으로 나간다. 문을 닫은 건물에 남긴 서류나 잃어버린 외장 디스크도 유출이다.

**먼저 할 일**

- 사무실, 창고, 차, 직원 집에 있는 서류와 디스크를 모두 적는다.
- 보관할 기간이 끝난 것만 파쇄하거나 부순다. 디스크는 포맷만 하고 버리지 않는다.
- 업체에 맡기면 디스크 번호가 하나씩 적힌 증명서를 받아 목록과 맞춘다.
- 들고 나가는 저장장치는 암호화한다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제10조 제2항·제3항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 개인정보가 든 서류와 저장장치는 잠금장치가 있는 곳에 두어야 한다. 저장장치를 들고 나가고 들여오는 것도 통제해야 하지만, 따로 개인정보 시스템을 두지 않고 업무용 PC나 휴대기기로 처리하는 곳은 예외로 둘 수 있다.
- [안전성 확보조치 기준 제13조 제1항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 개인정보를 없앨 때는 태우거나 부수기, 자기장으로 지우는 전용 장비 쓰기, 되살릴 수 없게 초기화하거나 덮어쓰기 가운데 하나를 해야 한다.

**이 저장소의 대비책: 일부**

- [`RETIRE_AND_DISPOSE.md`](../templates/sme-ops/RETIRE_AND_DISPOSE.md) `## 5. 종이와 저장장치를 없애는 방법`: 없애는 방법과 업체 증명서에서 볼 것
- 모자란 점: 점검표만 있다. 서류가 어디에 있는지는 사람이 찾아야 한다.

<details><summary>관련 사고: 한국 2건, 해외 3건</summary>

- [개인정보보호위원회 결정 5건](KOREA_DECISIONS_2025_2026.md#p35)
- 2026-08-27 [국가아동권리보장원 저장매체 분실 제재](korea/2026.md#ncrc-2026-lost-media)
- 2026-08-18 [사무실 이사 중 분양계약서 사본을 쓰레기장에 버림](korea/2026.md#ga-development-2025-contracts-trash)
- 2026-09-02 [문 닫은 병원에 남겨진 환자의 종이 기록](world/UK_IRELAND.md#hse-ireland-2023-paper-records) (아일랜드)
- 2026-06-08 [규슈전력송배전 백업 저장장치 행방불명](world/JAPAN.md#kyuden-td-2026-lost-drive) (일본)
- 2025-08-01 [태국 병원, 환자 기록이 과자 포장지가 됨](world/ASIA_OCEANIA_AFRICA.md#thailand-2025-hospital-paper-records) (태국)

</details>

### <a id="p36"></a>P36 고객에게 우리 회사를 사칭

예약이나 주문 내용을 아는 사람이 우리 이름으로 고객에게 가짜 결제를 요구한다. 유출된 정보, 뚫린 상담 계정, 가짜 기지국 문자가 쓰인다.

**먼저 할 일**

- "우리는 메신저로 결제를 요구하지 않습니다"처럼 우리가 하지 않는 일을 고객에게 미리 알린다.
- 우리 메일 주소를 흉내 내지 못하게 하는 설정(SPF, DKIM, DMARC)을 넣는다.
- 사칭 신고가 들어오면 바로 공지하고, 같은 내용을 받았을 다른 고객에게도 알린다.
- 단체 문자 기능에 하루 한도를 두고, 발송량이 갑자기 늘면 알림을 받는다. 뚫린 관리자 계정으로 가짜 문자를 보낸 사고가 있었다.

**이 저장소의 대비책: 일부**

- [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md) `## 6. 고객에게 우리 회사를 사칭`: 고객에게 미리 알리는 글과 신고가 왔을 때 할 일
- [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md) `### 우리 주소로 가짜 메일을 보내지 못하게 하는 설정`: SPF, DKIM, DMARC를 차례로 켜는 순서
- [`OVERSEAS_CUSTOMER_NOTICE.md`](../templates/sme-ops/OVERSEAS_CUSTOMER_NOTICE.md) `## 4. 홈페이지 짧은 공지`: 사칭을 조심하라는 영어와 일본어 공지
- [`mail_domain_check.py`](../reference/ops-python/mail_domain_check.py) `def judge_dmarc`: 남이 우리 주소로 보낸 가짜 메일을 받는 쪽이 걸러 내게 하는 설정(SPF, DMARC)이 있는지 밖에서 본다. DKIM은 열쇠 이름을 적어 줄 때만 본다
- [`twoPersonApproval.js`](../reference/backend-node/twoPersonApproval.js) `createApprovalDesk`: 단체 문자를 다른 사람이 승인해야 나가게 한다
- 모자란 점: 비슷한 주소로 만든 가짜 사이트, 문자, 전화는 막지 못한다. 가짜 사이트를 내리는 일은 기관과 통신사에 요청해야 한다.
- **Opus 5.6도 모르는 것:** 받은 메시지가 정말 우리가 보낸 것인지 고객이 쉽고 확실하게 확인하는 방법.

<details><summary>관련 사고: 한국 3건, 해외 9건</summary>

- [개인정보보호위원회 결정 1건](KOREA_DECISIONS_2025_2026.md)
- 2026-12-30 [SQL 삽입 사고 8건과 관리자 문자 기능 악용](korea/2026.md#kisa-2026-h2-sqli-sms-abuse)
- 2026-10-22 [출판사 채용 메일함 도용 추정과 지원자에게 온 가짜 문자](korea/2026.md#catholic-publisher-2024-hr-mailbox)
- 2024-02 [국립항공박물관, 함께 쓰던 관리자 계정으로 회원정보 유출과 사칭 문자](korea/2025.md#aviation-museum-2024-shared-admin)
- 2026-12-09 [캠핑장 예약 프로그램의 옛 코드로 생긴 유출](world/EUROPE.md#tommy-booking-2026-old-code) (네덜란드)
- 2026-11-24 [페이나우 전자영수증, 입구 하나를 막고 아흐레 뒤 또 하나를 발견](world/ASIA_OCEANIA_AFRICA.md#paynow-einvoice-2026-second-path) (대만)
- 2026-11-18 [롯카테이 온라인숍 결제 화면 변조](world/JAPAN.md#rokkatei-2026-online-shop-card) (일본)
- 2026-11-09 [차에 실은 가짜 휴대전화 기지국 적발](world/JAPAN.md#tokyo-2026-fake-base-station) (일본)
- 2026-10-06 [진짜 에이소스 앱에 뜬 협박 메시지](world/UK_IRELAND.md#asos-2026-push-notification) (영국)
- 2026-04-13 [부킹닷컴 예약 정보 노출](world/EUROPE.md#booking-com-2026-reservation-data) (네덜란드)
- 2025-12-23 [손님을 속이는 데 쓰인 호텔 계정 탈취](world/WORLDWIDE.md#hotels-2025-hijacked-booking-accounts) (여러 나라)
- 2025-05-15 [코인베이스, 상담 직원이 돈을 받고 고객 정보를 넘겼다](world/AMERICAS.md#coinbase-2025-bribed-support) (미국)
- 2025-04-03 [증권 계좌 탈취와 무단 주식 거래](world/JAPAN.md#japan-brokerages-2025-account-takeover) (일본)

</details>

### <a id="p99"></a>P99 원인이 공개되지 않음

회사나 당국이 원인을 밝히지 않았거나, 아직 조사하고 있다.

**먼저 할 일**

- 후속 발표가 나오면 이 목록의 문제 번호와 출처를 고친다.

**이 저장소의 대비책: 모름**

- 모자란 점: 원인을 모르므로 어떤 대비책이 맞는지 적을 수 없다.
- **Opus 5.6도 모르는 것:** 이 사고들을 무엇으로 막을 수 있었는지.

<details><summary>관련 사고: 한국 84건, 해외 35건</summary>

- [개인정보보호위원회 결정 4건](KOREA_DECISIONS_2025_2026.md#p99)
- 2027-01-01 [물류대행사 시스템 침해와 쇼핑몰 고객 배송정보 유출](korea/2027.md#fassto-2026-fulfillment-wms)
- 2026-12-31 [메일 발송 대행사 서버 불법 접근과 고객사의 유출 가능성 안내](korea/2026.md#cheomsoft-2026-mymailer)
- 2026-12-31 [KFC코리아 그룹웨어 무단 접속과 급여 문서 유출](korea/2026.md#kfc-korea-2026-groupware)
- 2026-12-31 [중소기업협회 플랫폼 회원정보·첨부서류 유출](korea/2026.md#mainbiz-2026-platform-attachments)
- 2026-12-30 [경기도 장애인 기회소득 용역업체 침해](korea/2026.md#gyeonggi-2026-disability-vendor)
- 2026-12-30 [시놀로지 NAS를 노린 랜섬웨어](korea/2026.md#kisa-2026-h2-nas-ransomware)
- 2026-12-29 [클라우드 총판의 협력사 포털 무단 접근과 접속 중단](korea/2026.md#aiclrun-2026-partner-portal)
- 2026-12-29 [리테일테크 유지보수·개발용 DB 랜섬웨어](korea/2026.md#retailtech-2026-maintenance-db)
- 2026-12-28 [CU 점포 관리 앱의 점주·근무자 정보 유출](korea/2026.md#cu-school-2026-store-staff)
- 2026-12-27 [비굿 거래처 계약·계좌 자료 유출](korea/2026.md#bgood-2026-supplier-files)
- 2026-12-27 [카카오클라우드 관리자 계정 탈취](korea/2026.md#kakao-cloud-2026-admin)
- 2026-12-27 [LG CNS 기술지원 시스템 침해와 고객사 유출](korea/2026.md#lg-cns-2026-gcss)
- 2026-12-25 [관세청 여행자 세관신고 웹 유출](korea/2026.md#customs-service-2026-declaration)
- 2026-12-24 [대출모집인 5만 9천여 명의 주민등록번호 등 유출](korea/2026.md#kfb-2026-loan-agents)
- 2026-12-23 [글로우픽 관리자 시스템 침입과 회원 계정 117만 개 유출](korea/2026.md#glowpick-2026-admin-system)
- 2026-12-22 [마케팅 솔루션 회사의 거래서류·문의 내역 유출](korea/2026.md#featuring-2026-masked-data)
- 2026-12-21 [전북 산하 9개 기관 공동업무시스템 해킹](korea/2026.md#jeonbuk-agencies-2026-shared-system)
- 2026-12-18 [한컴위드, 쓰지 않던 이메일 백업 서버에서 메일 사본 유출](korea/2026.md#hancomwith-2026-unused-mail-backup)
- 2026-12-15 [아트박스 온라인몰 품 유출](korea/2026.md#artbox-2026-poom)
- 2026-12-14 [본죽 운영사 랜섬웨어](korea/2026.md#bonif-2026-ransomware)
- 2026-12-14 [한미약품그룹 업무 문서 유출, 고객·주주·직원 정보 포함 가능성](korea/2026.md#hanmi-2026-shared-documents)
- 2026-12-14 [법무부 출입국 홈페이지 3곳 외국인 정보 유출](korea/2026.md#moj-2026-immigration-portals)
- 2026-12-12 [카드 결제 대행사의 가맹점 직원 정보 유출과 지역화폐 카드정보 유출 의심](korea/2026.md#nice-2026-merchant-services)
- 2026-12-12 [풀무원 온라인몰 회원정보와 공동현관 비밀번호 유출](korea/2026.md#pulmuone-2026-shop)
- 2026-12-10 [사법정보공개포털, 공개하지 않는 판례가 우회 경로로 열람됨](korea/2026.md#court-precedent-2026-hidden-judgments)
- 2026-12-10 [롯데온 714만 명 유출](korea/2026.md#lotteon-2026-login)
- 2026-12-08 [점포라인 데이터베이스가 암호화돼 백업으로 복구 진행](korea/2026.md#jumpoline-2026-db-encrypted)
- 2026-12-07 [로컬푸드 시스템 위탁업체 서버 침입과 농가 정보 유출](korea/2026.md#happyict-2026-localfood)
- 2026-12-07 [LF몰 고객 15만여 명 유출, 조사 중 추가 유출 확인](korea/2026.md#lfmall-2026-second-finding)
- 2026-12-06 [LG에너지솔루션 전 세계 공장 가동 중단](korea/2026.md#lg-energy-solution-2026-shutdown)
- 2026-12-06 [NHN클라우드 침해와 페이코 606만 명 유출](korea/2026.md#nhn-cloud-payco-2026-breach)
- 2026-12-04 [알뜰폰 프리티 홈페이지 회원 등 5만 7천여 명 정보 유출](korea/2026.md#freetelecom-2026-member-db)
- 2026-12-03 [레진코믹스 옛 저장소의 회원정보 유출](korea/2026.md#lezhin-2026-old-storage)
- 2026-12-02 [식당 태블릿 주문 서비스의 점주 계정과 손님 번호 유출](korea/2026.md#torder-2026-store-accounts)
- 2026-12 [제주도시가스 랜섬웨어](korea/2026.md#jeju-citygas-2026-ransomware)
- 2026-12 [웅진씽크빅 학습정보·인사정보 유출](korea/2026.md#woongjin-thinkbig-2026-api)
- 2026-11-29 [나눔과나눔 백업 NAS 침해](korea/2026.md#nanum-2026-backup-nas)
- 2026-11-26 [다나와 서비스 중단과 쇼핑몰 제작 서비스 메이크샵 회원정보 유출](korea/2026.md#connectwave-2026-danawa-makeshop)
- 2026-11-26 [과학기술인공제회 회원정보 약 21만 건 유출](korea/2026.md#sema-2026-member-data)
- 2026-11-22 [한국전력 한전ON·전자조달시스템 유출](korea/2026.md#kepco-2026-kepco-on)
- 2026-11-18 [온라인 교양 강의 서버에서 졸업생·옛 회원 정보까지 유출](korea/2026.md#jeonju-univ-2026-aha)
- 2026-11-18 [KG에듀원 옛 교육이력 사이트 유출](korea/2026.md#kgeduone-2026-legacy-site)
- 2026-11-16 [보험중개사 두 곳의 단체보험 청구 시스템 유출](korea/2026.md#lk-hws-insurance-brokers-2026)
- 2026-11-14 [노란우산 가입자 정보 유출](korea/2026.md#yellow-umbrella-2026-homepage)
- 2026-11-13 [정부 창업 지원사업에 참여한 AI 서비스 '로폼' 이용자 2만여 명 정보 유출](korea/2026.md#amicuslex-2026-lawform)
- 2026-11-13 [외교부가 받은 메일의 첨부파일이 바이러스 검사 사이트에 공개됨](korea/2026.md#mofa-2026-virustotal-attachments)
- 2026-11-12 [멀티캠퍼스 온라인 직원교육 서비스 유출](korea/2026.md#multicampus-2026-learning-platform)
- 2026-11-06 [안전보건공단 약 9만 명 정보 무단 반출, 2년 9개월 뒤 확인](korea/2026.md#kosha-2024-unauthorized-export)
- 2026-11-04 [공공배달앱 점주 계좌번호와 직원 접속정보 유출](korea/2026.md#daeguro-2026-store-accounts)
- 2026-11 [중소 금융업체 자금 탈취(이나인페이·줌펀드·페이허브 등)](korea/2026.md#inainpay-zoomfund-2026-theft)
- 2026-11 [대학 연구관리시스템(rERP) 등 연쇄 해킹](korea/2026.md#universities-2026-rerp)
- 2026-10-26 [AI를 이용한 학원·병원·골프장 등 90여 곳 해킹 사건](korea/2026.md#seoul-police-2026-ai-90-firms)
- 2026-10-16 [할리스, 예전 멤버십 개편 때 만든 임시 파일에서 회원정보 유출](korea/2026.md#hollys-2026-old-temp-file)
- 2026-10-14 [금융회사 16곳 연쇄 침해](korea/2026.md#finance-16-firms-2026-chain)
- 2026-09-28 [한국은행 연수 위탁업체 깃허브 침해](korea/2026.md#bok-vendor-2026-github)
- 2026-09-23 [도메인·호스팅 업체의 고객 연락처 유출](korea/2026.md#gabia-2026-request-validation)
- 2026-09 [맑은소프트 온라인 교육 플랫폼 유출](korea/2026.md#malgnsoft-2026-lms)
- 2026-08-28 [배달대행 플랫폼 침해와 가맹점·주문 고객 정보 유출](korea/2026.md#fly-delivery-2026-platform-breach)
- 2026-08-20 [민간 품질 인증기관 서버 해킹](korea/2026.md#private-ca-2026-businesscard)
- 2026-07-14 [GitHub 개인 액세스 토큰 대량 유출](korea/2026.md#police-2026-github-pat-leak)
- 2026-07-09 [약국 처방전 인식 서비스 침해](korea/2026.md#cresoty-2026-prescription-scan)
- 2026-06-26 [한국식품산업협회 교육시스템 회원정보 유출](korea/2026.md#kfia-2026-education-vendor)
- 2026-06-05 [CU 편의점 택배 개인정보 유출](korea/2026.md#bgf-networks-2026-cupost)
- 2026-06-05 [에스티유니타스(영단기·공단기) 유출](korea/2026.md#stunitas-2026-academy)
- 2026-05-24 [1365 자원봉사포털 개인정보 유출](korea/2026.md#mois-1365-2026-download)
- 2026-04 [다글로(액션파워) 랜섬웨어 장애](korea/2026.md#daglo-2026-ransomware)
- 2026-03-24 [채용 플랫폼 캐치 회원정보 유출](korea/2026.md#catch-2026-website)
- 2026-03 [비스트 랜섬웨어의 국내 제조·제약 3곳 공격 주장](korea/2026.md#beast-2026-manufacturers)
- 2026-03 [현대엘리베이터 거래처 임직원 정보 유출](korea/2026.md#hyundai-elevator-2026-account)
- 2026-01-12 [교원그룹 랜섬웨어](korea/2026.md#kyowon-2026-ransomware)
- 2025-12-29 [인하대 랜섬웨어와 구성원 정보 유출](korea/2025.md#inha-university-2025-ransomware)
- 2025-12-25 [아시아나항공 사내망 임직원 정보 유출](korea/2025.md#asiana-airlines-2025-intranet)
- 2025-11-27 [업비트 솔라나 계열 자산 유출](korea/2025.md#upbit-2025-solana-wallet)
- 2025-11-18 [LG에너지솔루션 해외 공장 랜섬웨어](korea/2025.md#lg-energy-solution-2025-overseas-plant)
- 2025-09-19 [수면의원 검사실 CCTV 영상 유출](korea/2025.md#soom-sleep-clinic-2025-cctv-nvr)
- 2025-09 [전산 위탁사 침해로 번진 자산운용사 연쇄 랜섬웨어](korea/2025.md#gjtec-2025-asset-managers-ransomware)
- 2025-08-18 [웰컴금융 계열 대부업체 랜섬웨어](korea/2025.md#welrix-fni-2025-ransomware)
- 2025-08-11 [예스24 두 번째 랜섬웨어](korea/2025.md#yes24-2025-second-ransomware)
- 2025-08 [LG유플러스 계정관리 서버 정보 유출과 서버 폐기 의혹](korea/2025.md#lg-uplus-2025-appm-server-disposal)
- 2025-06-10 [예스24 랜섬웨어 서비스 중단(1차)](korea/2025.md#yes24-2025-ransomware)
- 2025-06-03 [까르띠에 고객정보 유출](korea/2025.md#cartier-2025-customer)
- 2025-05-07 [CJ올리브네트웍스 코드서명 인증서 탈취](korea/2025.md#cj-olivenetworks-2025-codesign)
- 2025-05-01 [알바몬 임시저장 이력서 유출](korea/2025.md#albamon-2025-resume-preview)
- 2025-03 [한국지능정보사회진흥원 자료 파일 유출](korea/2025.md#nia-2025-file-leak)
- 2026-12-25 [취리히생명 일본: 계약이 끝난 사람과 자료만 요청한 사람의 정보도 유출](world/JAPAN.md#zurich-life-japan-2026-mypage) (일본)
- 2026-12-24 [베네세: 중학 강좌 침입으로 가정과 학교 서비스 전면 중단](world/JAPAN.md#benesse-2026-christmas-service-stop) (일본)
- 2026-12-24 [전자서명 업체를 통해 새어 나간 엔데사 고객정보](world/EUROPE.md#endesa-2026-signature-supplier) (스페인)
- 2026-12-24 [쇼핑몰 제작 서비스 숍서브 전면 중단](world/JAPAN.md#estore-shopserve-2026-christmas-shutdown) (일본)
- 2026-12-23 [일본 켄터키: 쓰고 있던 자료 분석 서비스에서 앱 회원 정보 유출 가능성](world/JAPAN.md#kfc-japan-2026-analytics-service) (일본)
- 2026-12-22 [디지털청: 마이나포털 전자신청 무단 접속](world/JAPAN.md#digital-agency-mynaportal-2026-applications) (일본)
- 2026-12-21 [바가로, 저장된 비밀번호와 그것을 푸는 열쇠가 함께 유출](world/AMERICAS.md#vagaro-2026-password-key) (미국)
- 2026-12-18 [노지마: 사내 자료 분석용 시스템에서 회원정보 유출](world/JAPAN.md#nojima-2026-analysis-system) (일본)
- 2026-12-16 [칼셀은행, 이상 거래를 보고 시스템을 빨리 끔](world/ASIA_OCEANIA_AFRICA.md#bank-kalsel-2026-fast-shutdown) (인도네시아)
- 2026-12-16 [종료한 AI 서비스 "옛 차프로"의 API 키 유출](world/JAPAN.md#expert-chapro-2026-closed-service-api-keys) (일본)
- 2026-12-14 [오나마에닷컴 임대 서버와 코노하 윙, 전체 서버 중단과 재구축](world/JAPAN.md#gmo-internet-2026-rental-server-rebuild) (일본)
- 2026-12-10 [욧포, 쇼핑몰 후기 서비스에서 빠져나간 구매자 정보](world/WORLDWIDE.md#yotpo-2026-shop-review-widget) (여러 나라)
- 2026-12-04 [울워스, 납품업체가 종이 주문서로 돌아간 슈퍼마켓 공격](world/ASIA_OCEANIA_AFRICA.md#woolworths-2026-supplier-orders) (호주)
- 2026-12-02 [CBT솔루션즈: 밖에서 바꿔 버린 수험생 로그인 정보](world/JAPAN.md#cbt-solutions-2026-login-rewrite) (일본)
- 2026-12-02 [마콩타, 작은 회사들이 쓰는 온라인 회계 서비스를 예방 차원에서 멈춘 사고](world/EUROPE.md#macompta-2026-accounting-service) (프랑스)
- 2026-12-01 [109시네마즈 전관 휴관](world/JAPAN.md#tokyu-recreation-2026-cinema-closure) (일본)
- 2026-12 [기프트카드 처리 업체 인터솔브 공격으로 카드 사용 중단](world/EUROPE.md#intersolve-2026-gift-cards) (네덜란드)
- 2026-11-26 [이지DNS, 고객이 맡긴 클라우드 키로 AI 서비스를 쓴 사고](world/AMERICAS.md#easydns-2026-stored-cloud-keys) (캐나다)
- 2026-11-21 [타워레코드 온라인: 지워지지 않고 남아 있던 탈퇴 회원 정보도 유출](world/JAPAN.md#tower-records-japan-2026-online-store) (일본)
- 2026-11-18 [키푸 가맹점 접속 키 노출 가능성](world/AMERICAS.md#khipu-2026-merchant-api-keys) (칠레)
- 2026-11-10 [일본상공회의소: 인터넷 시험 관리 시스템에 심어진 악성 파일](world/JAPAN.md#jcci-2026-net-exam-system) (일본)
- 2026-11-09 [니토리: 회원과 주문 정보 최대 3,762만 건](world/JAPAN.md#nitori-2026-member-orders) (일본)
- 2026-11-02 [베겟, 클라우드와 함께 백업까지 지워진 호스팅 회사](world/EUROPE.md#beget-2026-cloud-wiped) (러시아)
- 2026-10-06 [광고 대행사 솔티독의 구글 광고 관리 계정 탈취](world/JAPAN.md#saltydog-2026-google-ads-manager) (일본)
- 2026-10-05 [야키니쿠킹: 앱에 등록된 정보 거의 모두 유출](world/JAPAN.md#yakiniku-king-monogatari-2026-app) (일본)
- 2026-08-31 [은행 돈을 훔친 혐의를 받는 전 IT 인턴](world/ASIA_OCEANIA_AFRICA.md#cabs-2026-former-intern) (짐바브웨)
- 2026-08-28 [코프야마구치: 지워진 데이터베이스를 그날 안에 복구](world/JAPAN.md#coop-yamaguchi-2026-line-miniapp-deleted) (일본)
- 2026-08-26 [퀘벡 건설위원회, 2주 중단과 개인정보 유출](world/AMERICAS.md#ccq-2026-cyberattaque) (캐나다)
- 2026-08-17 [사쿠라인터넷: 임대 서버와 고객 관리 시스템 침입](world/JAPAN.md#sakura-internet-2026-rental-server) (일본)
- 2026-07 [사이버 공격 뒤 도산 절차를 신청한 독일 섬유 가공업체 ZEGO](world/EUROPE.md#zego-2026-insolvency) (독일)
- 2026-05 [스위스 영상의학 센터 연합 랜섬웨어](world/EUROPE.md#groupe-3r-2026-ransomware) (스위스)
- 2026-04-13 [부킹닷컴 예약 정보 노출](world/EUROPE.md#booking-com-2026-reservation-data) (네덜란드)
- 2025-09-11 [베트남 신용정보센터(CIC), 신용 자료 도난 정황](world/ASIA_OCEANIA_AFRICA.md#vietnam-cic-2025-credit-data) (베트남)
- 2025-09-02 [멈춘 재규어 랜드로버, 일감이 끊긴 수천 개 협력사](world/UK_IRELAND.md#jaguar-land-rover-2025-suppliers) (영국)
- 2025-05-20 [냉장 물류회사 랜섬웨어, 작은 식품회사 물건이 창고에 묶이다](world/UK_IRELAND.md#peter-green-chilled-2025-orders) (영국)

</details>

## 4. 숫자로 보기

| 내용 | 기간 | 설명 | 출처 |
|---|---|---|---|
| 2025년 침해사고 신고 | 2025년 | 2,383건. 2024년 1,887건보다 26.3% 늘었다. 서버 해킹 1,053건, 디도스 588건, 랜섬웨어 274건. | [바이라인네트워크](https://byline.network/2026/01/27-564/) |
| 2026년 상반기 침해사고 신고 | 2026년 1\~6월 | 1,236건으로 1년 전보다 19.5% 늘었다. 랜섬웨어는 82건에서 145건으로 늘었다. 랜섬웨어를 신고한 기업의 84.1%가 백업을 갖고 있었지만, 백업까지 감염된 비율이 38.5%였다. | [디지털타임스](https://www.dt.co.kr/article/12075768) |
| 신고한 기업 가운데 중소기업 | 2022년\~2026년 6월 | 2025년 80.3%(1,913건), 2026년 상반기 80.7%(997건). 두 번 이상 신고한 기업은 782곳이다. | [정보통신신문](https://www.koit.co.kr/news/articleView.html?idxno=209501) |
| 2025년 개인정보 유출 신고 | 2025년 | 447건으로 1년 전보다 45.6% 늘었다. 해킹 276건(62%), 업무 과실 110건(25%), 시스템 오류 24건(5%). 위원회는 그해 227건을 조사해 과징금 40건(1,677억 원)과 과태료 125건을 매겼다. 민간 150건 가운데 절반인 75건이 중소기업이다. | [개인정보보호위원회](https://pipc.go.kr/np/cop/bbs/selectBoardArticle.do?bbsId=BS074&mCode=C020010000&nttId=12078) |
| 2026년 개인정보 유출 신고 | 2026년 1\~11월 | 11월까지 1,508건으로 2025년 전체 447건의 세 배가 넘는다. 11월 한 달에만 487건이다. 민간 1,153건 가운데 84%(970건)는 해킹이었고, 공공 355건 가운데 61%(218건)는 문서를 잘못 보내거나 게시한 업무 과실이었다. | [머니투데이(개인정보위 자료)](https://www.mt.co.kr/tech/2026/12/21/2026122108390047168) |
| 2026년 개인정보 유출 신고의 원인 | 2026년 1\~10월 | 1\~10월 1,019건을 분석했다. 민간에서는 중소기업의 신고가 가장 많았다. 가장 큰 원인은 인터넷에 열린 시스템의 약점으로, 접근통제와 공개 설정이 부족한 경우가 첫째, API를 변조하거나 인증을 건너뛴 경우가 둘째였다. 훔친 계정과 접속키를 쓴 유출이 크게 늘어 SQL 삽입 같은 웹 공격과 비슷해졌다. | [개인정보보호위원회(정책브리핑)](https://m.korea.kr/briefing/pressReleaseView.do?newsId=156791185) |
| 2026년 공개 사고 190건의 유형 | 2026년 1월\~12월 초 | 공급망·위탁업체 39건, 웹 취약점 36건, API·조회 기능 16건. 75건은 조사 중이라 경위를 알 수 없다. 보안회사 한 곳의 집계다. | [보안뉴스](https://www.boannews.com/news/articleView.html?idxno=148062) |
| 2026년 침해사고의 원인 | 2026년 1월\~12월 8일 | KISA의 사고 분석을 맡은 보안회사 플레인비트에 넘어온 1,653건을 분석한 결과다. 원인을 알아낸 사고 가운데 계정 탈취가 49.6%, 웹 취약점이 39.7%였다. 웹 취약점 사고에서는 파일 올리기 기능을 노린 경우가 39.1%로 가장 많았다. 한 달 평균은 상반기 96.8건에서 7\~11월 192.2건으로 늘었다. | [아이뉴스24](https://www.inews24.com/view/2035592) |

## 5. 바뀐 법과 지원

신고와 통지 기한은 [법정 기한표](CISO_PLAYBOOK_BILINGUAL.md#4-15-minute-incident-response-ir--72-hour-pipckisa-checklist)에 법 조문과 함께 정리했습니다. 이 문서는 법률 자문이 아닙니다.

| 내용 | 시행 또는 보도 | 설명 | 출처 |
|---|---|---|---|
| 침해사고 신고 | 시행 중 | 홈페이지나 앱 같은 온라인 서비스를 하는 회사는 해킹을 안 때부터 24시간 안에 신고해야 한다. 늦거나 신고하지 않으면 과태료가 5천만 원까지 나올 수 있다(정보통신망법 제48조의3, 제76조). | [한국인터넷진흥원](https://www.boho.or.kr/kr/subPage.do?menuNo=205033) |
| 개인정보의 안전성 확보조치 기준 | 2026-07-01 (제2026-9호) | 개인정보를 다루면 지켜야 하는 최소 기준이다. 1만 명 미만의 정보를 다루는 소상공인·개인·단체는 내부 관리계획을 쓰지 않아도 되지만, 접근 권한, 암호화, 접속기록 같은 나머지는 지켜야 한다. | [국가법령정보센터](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80) |
| 개인정보 보호법 개정 | 2026-09-11 | 과징금 상한은 전체 매출액의 3%다. 고의나 중과실로 3년 안에 반복하거나 1천만 명 이상이 피해를 입는 등 무거운 경우 10%까지 오른다. 유출이 확정되지 않아도 가능성이 높으면 72시간 안에 알려야 한다. 대표자가 최종 책임자로 적혔다. | [대한민국 정책브리핑](https://www.korea.kr/briefing/policyBriefingView.do?newsId=156781112) |
| 정보통신망법 개정 | 2026-10-01 | 고의나 중과실로 5년 안에 침해사고가 두 번 이상 나면 매출액의 최대 3%를 과징금으로 낼 수 있다. 정황만으로도 정부가 조사할 수 있다. | [국가법령정보센터](https://www.law.go.kr/LSW/lsRvsDocListP.do?lsId=004797&chrClsCd=010202&lsRvsGubun=all) |
| 정부 종합대책(2026년 12월 18일) | 계획. 점검은 2027년 1분기까지 | 아직 법이 아니라 계획이다. 회사가 필요 없는 계정과 권한, 안 쓰는 홈페이지와 API, 고치지 않은 약점, 기간이 지난 개인정보를 2027년 1분기까지 스스로 점검하게 한다. 네 가지를 이 저장소로 점검하는 법은 templates/sme-ops/README.md에 있다. 해킹과 개인정보 유출을 한 번에 신고하는 창구를 2027년에 시범으로 열고, 비영리단체에도 해킹 신고 의무를 지운다. 증거를 숨기거나 고치면 매출액의 3%까지 과징금을 물리는 제도도 만든다. 미리 투자하거나 빨리 대응한 회사의 과징금은 줄인다. 작은 회사의 사고 수습을 돕는 긴급 지원도 계획에 있다. | [개인정보보호위원회](https://www.pipc.go.kr/np/cop/bbs/selectBoardArticle.do?bbsId=BS074&mCode=C020010000&nttId=12740) |
| 정보보호 공시 대상 확대 | 2027-01-01 | 코스피·코스닥 상장사와 ISMS 인증 의무 기업으로 넓어졌다. 소기업은 2029-01-01부터다. | [IT·개인정보·데이터 법률노트](https://datalaw.kr/posts/info-security-disclosure-expansion-2027/) |
| ISMS-P 인증 의무화 | 2027-07-01 | 주요 개인정보처리자는 2028년 말까지 인증을 받아야 한다고 정부가 설명했다. 누가 대상인지는 2027년 상반기에 시행령으로 정할 예정이다. | [대한민국 정책브리핑](https://www.korea.kr/briefing/policyBriefingView.do?newsId=156781112) |
| 인공지능기본법 | 2026-01-22 | 생성형 AI를 서비스에 넣으면 이용자에게 알리고 결과물에 표시해야 할 수 있다. 과태료는 계도기간이 끝난 뒤 부과한다. 계도기간이 언제 끝나는지는 찾지 못했다. | [IT·개인정보·데이터 법률노트](https://datalaw.kr/posts/ai-basic-law-grace-period-penalty/) |
| 전자금융거래법 개정안 | 정해지지 않음 | 해킹 과징금 상한을 매출액의 3%까지 올리는 안이 국회에 있다. 2026-12-08 소위원회에서 처리되지 않았다. | [서울신문](https://www.seoul.co.kr/news/economy/2026/12/08/20261208500301) |
| 랜섬웨어 복구 지원 | 2026-07 | 정부 지원으로 중소 제조사 두 곳이 돈을 내지 않고 파일을 모두 되살렸다. 바로 신고하고 감염된 시스템을 보존해야 가능성이 커진다. 모든 랜섬웨어가 풀리는 것은 아니다. | [전자신문](https://www.etnews.com/20260706000410) |
| KISA의 점검과 기술 지원 | 2027-01-02 확인 | 침입 흔적을 찾는 프로그램, 서버와 홈페이지 점검, 원인 분석, 디도스 대피소가 있다. 누가 쓸 수 있고 어디에 전화하는지는 templates/sme-ops/FREE_HELP.md에 모았다. | [KISA 보호나라](https://www.boho.or.kr/kr/subPage.do?menuNo=205002) |
| 랜섬웨어 복구 프로그램 찾기 | 2027-01-02 확인 | 이미 풀린 랜섬웨어의 복구 프로그램을 모아 둔 국제 사이트다. 돈을 보내기 전에 먼저 찾아본다. | [노모어랜섬](https://www.nomoreransom.org/ko/index.html) |

## 6. Opus 5.6도 모르는 것

다음 사람이나 다음 모델이 답을 찾으면 고쳐 주세요.

- [P01](#p01) 주인 확인이 빠진 곳을 하나도 놓치지 않고 찾아 주는 자동 도구가 있는지.
- [P03](#p03) 수천 개 주소에서 한 번씩만 천천히 시도하는 공격을 정상 로그인과 확실히 구분하는 방법.
- [P08](#p08) 잘 만든 사칭에 직원이 절대 속지 않게 하는 방법. 한 사람이 속아도 전체가 열리지 않게 권한을 나누는 것이 지금 아는 최선이다.
- [P10](#p10) 권한이 있는 직원이 화면을 휴대전화로 찍거나 손으로 옮겨 적는 것을 확실히 막는 방법.
- [P11](#p11) 작은 회사가 업체 내부의 실제 보안 상태를 밖에서 확실하게 확인하는 방법.
- [P12](#p12) 정상 업데이트 서버가 장악됐을 때 작은 회사가 미리 알아채는 방법.
- [P15](#p15) 파일을 남기지 않고 메모리에만 있는 악성코드를 작은 회사가 확실히 찾는 방법.
- [P19](#p19) 여러 주소에서 아주 천천히 조금씩 가져가는 유출을 정상 이용과 확실히 구분하는 방법.
- [P25](#p25) AI가 쓴 코드의 약점을 빠짐없이 찾는 방법. 이 저장소에 이번에 들어간 코드도 AI(Opus 5.6)가 썼으므로 사람의 검토가 필요하다.
- [P26](#p26) 통신사 안에서 일어나는 가로채기를 서비스 회사가 알아채는 방법.
- [P27](#p27) 해외로 이미 넘어간 돈을 작은 회사가 확실히 되찾는 방법. 거래처를 사칭한 송금 사기에 지급정지 법이 적용되는지에 대한 공식 해석도 찾지 못했다.
- [P28](#p28) 화면으로만 만난 지원자의 신분이 진짜인지 작은 회사가 확실히 가려내는 방법.
- [P29](#p29) 특정한 방문자에게만 나타나는 악성 스크립트를 밖에서 빠짐없이 찾는 방법.
- [P30](#p30) 글 속에 숨은 지시를 AI가 언제나 무시하게 만드는 방법. 이 자료를 쓴 Opus 5.6에도 같은 약점이 있다. 그래서 AI의 판단이 아니라 권한으로 막는다.
- [P31](#p31) 연결한 회사가 뚫린 것을 그 회사의 발표보다 먼저 확실히 알아채는 방법.
- [P32](#p32) 우리 회사가 몇 주를 준비해야 맞는지.
- [P34](#p34) 확인 단계가 빠진 주소를 하나도 놓치지 않고 찾아 주는 자동 도구가 있는지.
- [P36](#p36) 받은 메시지가 정말 우리가 보낸 것인지 고객이 쉽고 확실하게 확인하는 방법.
- [P99](#p99) 이 사고들을 무엇으로 막을 수 있었는지.

## 7. 조사한 방법과 빠진 것

2025년 1월 1일부터 2027년 1월 2일까지 공개되거나 처분이 나온 사고. 사고가 난 때는 더 이전일 수 있다. 검색한 날은 2026-12-31 \~ 2027-01-02입니다. 쓴 검색어 178개는 데이터 파일의 `coverage.searches`에 모두 있습니다.

- 전수 조사가 아니다. 2025년에 신고된 침해사고만 2,383건이고, 대부분은 회사 이름이 공개되지 않는다.
- 대기업과 공공기관 쪽으로 치우쳐 있다. 작은 가게, 병원, 학교, 교회, 협회의 사고를 한 번 더 찾아 넣었지만, 기사, 공식 결정문, 회사의 공지가 모두 없는 사고는 담지 못했다.
- 공식 발표의 절반 가까이는 원문이 아니라 발표를 전한 기사로 확인했다. 첨부파일로만 올라온 보도자료는 열지 못한 것이 많다.
- 기사 본문은 상당 부분을 자동 요약으로 읽었다. 본문에 나온 숫자는 링크된 글과 프로그램으로 대조했지만, 인용하기 전에 원문을 직접 확인해야 한다.
- 2026년 12월 사고는 대부분 조사 중이라 원인과 규모가 바뀔 수 있다. 2027년에 새로 난 사고는 담지 못했다.
- "찾지 못함"은 없다는 뜻이 아니다. 조사 결과나 처분이 나왔는데 검색에 잡히지 않았을 수 있다.
- 유출 자료가 올라오는 사이트와 공격자의 채널은 보지 않았다.
- 개인정보위의 결정은 일부만 읽었다. 읽은 결정은 [결정 목록](KOREA_DECISIONS_2025_2026.md)에 한 줄씩 적었다. 큰 사고의 처분은 사고 목록의 "결과"에 있다.
- 다른 곳의 사고 일지와 결정 목록을 이 목록과 비교했다. 2025년 1월부터 2026년 11월 9일까지의 사고와 결정 가운데 약 224건이 그때 이 목록에 없었다. 그중 원인이 공개됐고 배울 점이 분명한 것만 더 넣었고, 나머지는 지금도 빠져 있다. 2025년에 났지만 처분이 아직 없는 사고가 특히 많이 빠져 있다.
- 마지막 조사에서는 쓸 수 있는 검색 횟수가 다 떨어졌다. 2026년 11\~12월 사고의 가장 새로운 소식은 일부 확인하지 못했다.
- 디도스 공격과 시스템 장애는 국가정보자원관리원 화재처럼 크게 알려진 것 말고는 따로 검색하지 않았다.
- 법률 원문은 일부만 확인했다.

**이어서 찾을 곳**

- 2026년 7\~12월 사고 약 323건을 모은 일지. 여기에는 원인이 비교적 분명하거나 규모가 큰 것만 옮겼다. [www.coxnews.co.kr](https://www.coxnews.co.kr/news/articleView.html?idxno=7005)
- 개인정보위 처분 목록. 원인이 공식으로 확인된 사례를 더 찾을 수 있다. [datalaw.kr](https://datalaw.kr/sanctions)

## 8. 고치는 방법

1. [KOREA_INCIDENTS_2025_2026.json](KOREA_INCIDENTS_2025_2026.json)만 고칩니다. 이 문서와 사고 목록은 자동으로 만들어집니다.
2. `node tools/incident_map.js --write`를 실행합니다. 출처가 없거나 대비책 파일이 사라졌으면 오류로 알려 줍니다.
3. 규칙은 [AGENTS.md](../AGENTS.md)에 있습니다.

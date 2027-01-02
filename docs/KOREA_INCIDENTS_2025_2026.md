<!-- 자동으로 만든 문서입니다. 직접 고치지 마세요. docs/KOREA_INCIDENTS_2025_2026.json 를 고치고 node tools/incident_map.js --write 를 실행하세요. -->
# 한국 침해사고 2025~2026: 문제와 대비책

최근 한국에서 알려진 사고 273건(사고 261건, 당국의 권고 9건, 연구·조사 발표 2건, 공격자의 주장만 있음 1건)에서 **무엇이 잘못됐는지** 모으고, 그 문제를 줄이는 코드와 문서가 **이 저장소의 어디에 있는지** 연결했습니다. 대비책이 모자라면 모자란다고, 모르면 모른다고 적었습니다.

- 기준일: 2027-01-02
- 사고 하나하나의 내용과 출처: [2026년 12월에 알려진 97건](korea/2026-12.md), [2026년(12월 제외)에 알려진 81건](korea/2026.md), [2025년까지 알려진 95건](korea/2025.md), [문제별 목록](korea/BY_PROBLEM.md)
- 당국이 조사해 처분한 결정 88건: [개인정보보호위원회 결정 목록](KOREA_DECISIONS_2025_2026.md). 한 줄씩 적었습니다.
- 다른 나라의 사고 244건: [원어 요약과 한국어 번역](WORLD_INCIDENTS_2025_2026.md). 세 목록은 같은 문제 번호를 씁니다.
- 작성: Claude Opus 5.6(Anthropic이 만든 AI)이 공개된 보도와 공식 발표를 검색해 정리했다. 사람의 검토를 거치기 전의 초안이다.
- **대비책이 "있음"이라는 말은 그 사고를 막을 수 있었다는 뜻이 아닙니다.** 같은 종류의 문제를 줄이는 코드나 문서가 여기에 있다는 뜻입니다.
- 사실과 다른 내용이 있으면 [GitHub의 이슈](https://github.com/hajunho/saas-isolated-frame-security/issues)(누구나 읽는 글)로 알려 주세요. 출처를 확인해 고칩니다.

> **English summary.** This page maps publicly reported security incidents in Korea (2025–2026) to what went wrong and to the code or template in this repository that addresses it. Every incident lists its sources and whether each cause was confirmed by the authorities, stated by the company, only reported, or only claimed. Where there is no good answer, the page says so. The data is in [KOREA_INCIDENTS_2025_2026.json](KOREA_INCIDENTS_2025_2026.json).

## 1. 작은 회사가 먼저 할 일

보안 담당자가 없어도 위에서부터 하나씩 하면 됩니다. 한국 사고 목록에서 자주 나온 문제와 바로 할 수 있는 일을 기준으로 골랐습니다.

1. **밖에서 무엇이 보이는지 확인한다** ([P04](#p04), [P05](#p05), [P14](#p14))<br>Python이 처음이면 [실행하는 법](../templates/sme-ops/TOOLS.md)부터 본다. 우리 주소를 적은 파일을 만들고 `python reference/ops-python/outside_check.py 점검할주소.json`을 실행한다. 관리자 화면, 설정 파일, 백업 파일이 로그인 없이 열리면 그것부터 닫는다. 서버에 들어갈 수 있으면 `python reference/ops-python/web_folder_check.py 홈페이지폴더`로 폴더 안에 남은 DB 사본과 압축 파일도 찾는다.
2. **코드에 적힌 키를 찾아 바꾼다** ([P06](#p06))<br>`python reference/ops-python/secret_scan.py files 소스폴더`와 `python reference/ops-python/secret_scan.py history 소스폴더`를 실행한다. 두 번째 명령은 예전에 적었다가 지운 키까지 찾는다. 코드의 바뀐 기록(Git)이 남은 폴더에서만 된다. 나온 키는 지우기만 하지 말고 폐기한 뒤 새로 발급한다.
3. **업체와 퇴사자에게 남은 권한을 끊는다** ([P10](#p10), [P11](#p11), [P13](#p13), [P33](#p33))<br>[목록 예시](../templates/sme-ops/inventory.example.json)를 복사해 우리 회사 내용으로 채우고 `python reference/ops-python/sme_ops_check.py 목록.json`을 실행한다. 끝나는 날이 지난 임시 계정도 함께 찾는다. 달마다 한 번 반복한다.
4. **관리자 화면과 회사 메일에 2단계 인증을 켠다** ([P04](#p04), [P08](#p08), [P09](#p09))<br>돈이 들지 않는 경우가 많고, 비밀번호가 새어도 바로 들어오지 못한다. 직원용 점검표는 [여기](../templates/sme-ops/STAFF_AND_SAAS.md)에 있다.
5. **계좌가 바뀌었다는 연락은 전부터 알던 번호로 확인한다** ([P27](#p27), [P28](#p28))<br>[붙여 두는 한 장](../templates/sme-ops/PAYMENT_FRAUD.md)을 뽑아 돈을 보내는 사람 옆에 붙인다. 비밀번호를 초기화해 달라는 전화도 [같은 방법](../templates/sme-ops/IDENTITY_CHECK.md)으로 확인한다.
6. **백업 하나를 떼어 놓고 한 번 되돌려 본다** ([P16](#p16), [P23](#p23))<br>되돌려 보지 않은 백업은 있는지 없는지 모르는 백업이다. 평소에 [이 순서](../templates/sme-ops/TOOLS.md#도구-6-file_integritypy-몰래-바뀐-파일-p15-p16-p29)대로 파일 목록을 만들어 두면, 되돌린 파일이 그때와 같은지 비교할 수 있다.
7. **계정 두 개로 남의 정보가 열리는지 시험한다** ([P01](#p01))<br>A의 주문이나 글 주소를 복사해 B로 로그인한 창에 붙여 넣는다. 열리면 [주인을 확인하는 코드](../reference/backend-node/objectAccess.js)를 넣는다. 그다음부터는 [시험 도구](../reference/ops-python/two_account_check.py)로 날마다 확인한다.
8. **필요 없는 개인정보를 지운다** ([P18](#p18))<br>없는 정보는 유출되지 않는다. 탈퇴한 회원, 옛 사이트, 끝난 행사의 자료부터 본다. 얼마나 보관해야 하는지와 지우는 순서는 [보관 기간 표](../templates/sme-ops/KEEP_AND_DELETE.md)에 있다.
9. **신고할 곳과 안내문 초안을 종이로 뽑아 둔다** ([P20](#p20), [P32](#p32))<br>[초안](../templates/sme-ops/INCIDENT_NOTICE.md)의 1장을 채운다. 침해사고는 알게 된 때부터 24시간, 개인정보 유출은 72시간 안에 알려야 한다. [개인정보위가 처분한 결정](KOREA_DECISIONS_2025_2026.md)에서 가장 많이 나온 문제는 늦거나 빠진 통지와 신고다. 메일과 메신저가 멈춘 날 쓸 전화번호 목록도 [계획표](../templates/sme-ops/OUTAGE_PLAN.md)에 적어 함께 뽑는다. 공공기관에서 받을 수 있는 점검과 도움은 [여기](../templates/sme-ops/FREE_HELP.md)에 모았다.

## 2. 문제와 대비책 한눈에 보기

한국에서 사고가 많은 문제부터 적었습니다. 한 사고에 문제가 여러 개일 수 있어 합계는 사고 수보다 많습니다. "결정"은 개인정보보호위원회가 조사해 처분한 결정의 수이며, 한국 사고와 일부 겹칩니다.

| 문제 | 한국 | 해외 | 결정 | 대비책 | 어디에 있나 |
|---|---:|---:|---:|---|---|
| [P19](#p19) 기록과 탐지 부족 | 76 | 65 | 23 | 있음 | [`auditChain.js`](../reference/backend-node/auditChain.js)<br>[`bulkReadGuard.js`](../reference/backend-node/bulkReadGuard.js)<br>[`access_log_review.py`](../reference/ops-python/access_log_review.py)<br>[`ALERT_DUTY.md`](../templates/sme-ops/ALERT_DUTY.md) |
| [P11](#p11) 위탁업체와 유지보수 업체 | 59 | 85 | 6 | 일부 | [`VENDOR_CLAUSES.md`](../templates/sme-ops/VENDOR_CLAUSES.md)<br>[`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py)<br>[`remote-access/README.md`](../templates/remote-access/README.md) |
| [P04](#p04) 관리자 화면과 업무 계정이 뚫림 | 55 | 50 | 16 | 있음 | [`adminGate.js`](../reference/backend-node/adminGate.js)<br>[`loginGuard.js`](../reference/backend-node/loginGuard.js)<br>[`outside_check.py`](../reference/ops-python/outside_check.py)<br>[`twoPersonApproval.js`](../reference/backend-node/twoPersonApproval.js)<br>[`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) |
| [P18](#p18) 필요 없는 정보를 오래 보관 | 50 | 42 | 8 | 있음 | [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py)<br>[`retention_cleanup.py`](../reference/ops-python/retention_cleanup.py)<br>[`KEEP_AND_DELETE.md`](../templates/sme-ops/KEEP_AND_DELETE.md)<br>[`VENDOR_CLAUSES.md`](../templates/sme-ops/VENDOR_CLAUSES.md) |
| [P20](#p20) 늦은 신고와 증거 훼손 | 45 | 13 | 45 | 있음 | [`INCIDENT_NOTICE.md`](../templates/sme-ops/INCIDENT_NOTICE.md)<br>[`ALERT_DUTY.md`](../templates/sme-ops/ALERT_DUTY.md)<br>[`OVERSEAS_CUSTOMER_NOTICE.md`](../templates/sme-ops/OVERSEAS_CUSTOMER_NOTICE.md)<br>[`CISO_PLAYBOOK_BILINGUAL.md`](../docs/CISO_PLAYBOOK_BILINGUAL.md)<br>[`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) |
| [P01](#p01) 남의 정보가 열리는 조회 기능 | 41 | 15 | 11 | 있음 | [`objectAccess.js`](../reference/backend-node/objectAccess.js)<br>[`bulkReadGuard.js`](../reference/backend-node/bulkReadGuard.js)<br>[`two_account_check.py`](../reference/ops-python/two_account_check.py)<br>[`postgres-open-check.sql`](../templates/sme-ops/postgres-open-check.sql) |
| [P17](#p17) 평문 저장과 약한 암호화 | 36 | 15 | 19 | 있음 | [`dataAtRest.js`](../reference/backend-node/dataAtRest.js)<br>[`logMask.js`](../reference/backend-node/logMask.js)<br>[`security_gateway.py`](../reference/backend-python-fastapi/security_gateway.py)<br>[`objectAccess.js`](../reference/backend-node/objectAccess.js) |
| [P16](#p16) 랜섬웨어와 백업 | 30 | 41 | 5 | 일부 | [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py)<br>[`file_integrity.py`](../reference/ops-python/file_integrity.py)<br>[`INCIDENT_NOTICE.md`](../templates/sme-ops/INCIDENT_NOTICE.md)<br>[`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md)<br>[`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) |
| [P06](#p06) 접속키와 토큰 유출 | 25 | 36 | 0 | 있음 | [`secret_scan.py`](../reference/ops-python/secret_scan.py)<br>[`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py)<br>[`inventory.example.json`](../templates/sme-ops/inventory.example.json)<br>[`logMask.js`](../reference/backend-node/logMask.js)<br>[`APP_BEFORE_RELEASE.md`](../templates/sme-ops/APP_BEFORE_RELEASE.md) |
| [P02](#p02) SQL 삽입 | 24 | 8 | 1 | 일부 | [`sql_injection_check.py`](../reference/ops-python/sql_injection_check.py)<br>[`security_gateway.py`](../reference/backend-python-fastapi/security_gateway.py)<br>[`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md) |
| [P14](#p14) 공개 설정 실수 | 20 | 13 | 9 | 있음 | [`outside_check.py`](../reference/ops-python/outside_check.py)<br>[`outside-check.example.json`](../templates/sme-ops/outside-check.example.json)<br>[`web_folder_check.py`](../reference/ops-python/web_folder_check.py)<br>[`reverse-proxy-hardened.conf`](../templates/nginx/reverse-proxy-hardened.conf)<br>[`leftover-files.htaccess`](../templates/apache/leftover-files.htaccess)<br>[`leftover-files.web.config`](../templates/iis/leftover-files.web.config)<br>[`postgres-open-check.sql`](../templates/sme-ops/postgres-open-check.sql) |
| [P13](#p13) 업데이트하지 않은 서버와 잊힌 서버 | 16 | 40 | 4 | 일부 | [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py)<br>[`inventory.example.json`](../templates/sme-ops/inventory.example.json)<br>[`RETIRE_AND_DISPOSE.md`](../templates/sme-ops/RETIRE_AND_DISPOSE.md)<br>[`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md)<br>[`CCTV_AND_DEVICES.md`](../templates/sme-ops/CCTV_AND_DEVICES.md) |
| [P15](#p15) 웹셸과 오래 숨은 악성코드 | 16 | 12 | 7 | 일부 | [`uploadGuard.js`](../reference/backend-node/uploadGuard.js)<br>[`uploads-no-exec.conf`](../templates/nginx/uploads-no-exec.conf)<br>[`file_integrity.py`](../reference/ops-python/file_integrity.py)<br>[`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) |
| [P21](#p21) 사람의 실수 | 14 | 3 | 29 | 일부 | [`publish_check.py`](../reference/ops-python/publish_check.py)<br>[`twoPersonApproval.js`](../reference/backend-node/twoPersonApproval.js) |
| [P31](#p31) 연결해 둔 서비스가 뚫려 우리에게 번짐 | 11 | 16 | 1 | 일부 | [`CONNECTED_SERVICES.md`](../templates/sme-ops/CONNECTED_SERVICES.md)<br>[`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) |
| [P34](#p34) 확인 단계를 건너뛰는 결함 | 11 | 5 | 3 | 있음 | [`confirmedAction.js`](../reference/backend-node/confirmedAction.js)<br>[`two_account_check.py`](../reference/ops-python/two_account_check.py) |
| [P08](#p08) 직원 PC 감염과 사칭 | 9 | 35 | 2 | 일부 | [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md)<br>[`IDENTITY_CHECK.md`](../templates/sme-ops/IDENTITY_CHECK.md)<br>[`received_folder_check.py`](../reference/ops-python/received_folder_check.py)<br>[`supply-chain/README.md`](../templates/supply-chain/README.md) |
| [P05](#p05) 원격접속과 VPN | 9 | 28 | 2 | 일부 | [`sshd-hardened.conf`](../templates/remote-access/sshd-hardened.conf)<br>[`remote-access/README.md`](../templates/remote-access/README.md)<br>[`outside_check.py`](../reference/ops-python/outside_check.py)<br>[`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md) |
| [P33](#p33) 임시 계정과 미뤄 둔 조치 | 8 | 22 | 2 | 일부 | [`RETIRE_AND_DISPOSE.md`](../templates/sme-ops/RETIRE_AND_DISPOSE.md)<br>[`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) |
| [P22](#p22) 돈과 가상자산 무단 이체 | 8 | 11 | 0 | 일부 | [`twoPersonApproval.js`](../reference/backend-node/twoPersonApproval.js)<br>[`payeeGuard.js`](../reference/backend-node/payeeGuard.js)<br>[`stopSwitch.js`](../reference/backend-node/stopSwitch.js)<br>[`confirmedAction.js`](../reference/backend-node/confirmedAction.js) |
| [P10](#p10) 내부 직원과 퇴사자 | 6 | 9 | 3 | 일부 | [`bulkReadGuard.js`](../reference/backend-node/bulkReadGuard.js)<br>[`auditChain.js`](../reference/backend-node/auditChain.js)<br>[`access_log_review.py`](../reference/ops-python/access_log_review.py)<br>[`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) |
| [P03](#p03) 다른 곳에서 유출된 비밀번호로 로그인 시도 | 6 | 7 | 2 | 있음 | [`loginGuard.js`](../reference/backend-node/loginGuard.js) |
| [P32](#p32) 긴 중단을 버틸 준비 부족 | 5 | 33 | 0 | 일부 | [`OUTAGE_PLAN.md`](../templates/sme-ops/OUTAGE_PLAN.md)<br>[`stopSwitch.js`](../reference/backend-node/stopSwitch.js) |
| [P28](#p28) 본인 확인이 약한 초기화와 상담 창구 | 5 | 10 | 5 | 있음 | [`IDENTITY_CHECK.md`](../templates/sme-ops/IDENTITY_CHECK.md)<br>[`accountRecovery.js`](../reference/backend-node/accountRecovery.js) |
| [P07](#p07) 서명키와 인증서 | 5 | 5 | 0 | 일부 | [`signingKeyRing.js`](../reference/backend-node/signingKeyRing.js) |
| [P24](#p24) 기기의 기본 비밀번호 | 5 | 4 | 0 | 일부 | [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py)<br>[`outside_check.py`](../reference/ops-python/outside_check.py)<br>[`ERP_AND_NAS.md`](../templates/sme-ops/ERP_AND_NAS.md)<br>[`CCTV_AND_DEVICES.md`](../templates/sme-ops/CCTV_AND_DEVICES.md) |
| [P25](#p25) AI 도구 | 4 | 4 | 0 | 일부 | [`FE_MASTER_PROMPT.md`](../templates/vibe-coding/FE_MASTER_PROMPT.md)<br>[`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md)<br>[`outside_check.py`](../reference/ops-python/outside_check.py)<br>[`secret_scan.py`](../reference/ops-python/secret_scan.py)<br>[`received_folder_check.py`](../reference/ops-python/received_folder_check.py)<br>[`APP_BEFORE_RELEASE.md`](../templates/sme-ops/APP_BEFORE_RELEASE.md)<br>[`postgres-open-check.sql`](../templates/sme-ops/postgres-open-check.sql) |
| [P12](#p12) 개발 도구, 패키지, 업데이트 | 3 | 16 | 0 | 일부 | [`supply-chain/README.md`](../templates/supply-chain/README.md)<br>[`npmrc.example`](../templates/supply-chain/npmrc.example)<br>[`dependabot.example.yml`](../templates/supply-chain/dependabot.example.yml)<br>[`lockfile_check.py`](../reference/ops-python/lockfile_check.py)<br>[`received_folder_check.py`](../reference/ops-python/received_folder_check.py)<br>[`security_gateway.py`](../reference/backend-python-fastapi/security_gateway.py)<br>[`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) |
| [P36](#p36) 고객에게 우리 회사를 사칭 | 3 | 10 | 1 | 일부 | [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md)<br>[`OVERSEAS_CUSTOMER_NOTICE.md`](../templates/sme-ops/OVERSEAS_CUSTOMER_NOTICE.md)<br>[`mail_domain_check.py`](../reference/ops-python/mail_domain_check.py)<br>[`twoPersonApproval.js`](../reference/backend-node/twoPersonApproval.js) |
| [P29](#p29) 결제 화면과 홈페이지 스크립트 변조 | 3 | 8 | 0 | 있음 | [`page_script_check.py`](../reference/ops-python/page_script_check.py)<br>[`checkout-csp.conf`](../templates/nginx/checkout-csp.conf)<br>[`IsolatedSecureFrame.jsx`](../reference/frontend-react/IsolatedSecureFrame.jsx)<br>[`file_integrity.py`](../reference/ops-python/file_integrity.py) |
| [P23](#p23) 전산실과 서비스 중단 | 2 | 6 | 0 | 일부 | [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py)<br>[`OUTAGE_PLAN.md`](../templates/sme-ops/OUTAGE_PLAN.md)<br>[`FREE_HELP.md`](../templates/sme-ops/FREE_HELP.md) |
| [P26](#p26) 휴대전화 인증과 소액결제 | 2 | 3 | 0 | 일부 | [`adminGate.js`](../reference/backend-node/adminGate.js)<br>[`loginGuard.js`](../reference/backend-node/loginGuard.js) |
| [P35](#p35) 종이 서류와 버린 저장장치 | 2 | 3 | 5 | 일부 | [`RETIRE_AND_DISPOSE.md`](../templates/sme-ops/RETIRE_AND_DISPOSE.md) |
| [P30](#p30) 한도 없는 AI 에이전트와 AI 키 | 1 | 13 | 0 | 일부 | [`agentGuard.js`](../reference/backend-node/agentGuard.js)<br>[`stopSwitch.js`](../reference/backend-node/stopSwitch.js)<br>[`secret_scan.py`](../reference/ops-python/secret_scan.py)<br>[`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md) |
| [P27](#p27) 보낼 계좌를 속이는 송금 사기 | 1 | 11 | 0 | 있음 | [`PAYMENT_FRAUD.md`](../templates/sme-ops/PAYMENT_FRAUD.md)<br>[`payeeGuard.js`](../reference/backend-node/payeeGuard.js)<br>[`mail_domain_check.py`](../reference/ops-python/mail_domain_check.py) |
| [P09](#p09) 클라우드 서비스(SaaS) 권한을 속여 얻기 | 1 | 2 | 1 | 일부 | [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md) |
| [P99](#p99) 원인의 일부나 전부가 공개되지 않음 | 90 | 45 | 4 | 모름 | 원인을 모르므로 적을 수 없음 |

P99에는 들어온 길처럼 원인의 일부만 모르는 사고도 들어 있습니다. 확인된 원인이 하나도 없는 사고는 한국 21건, 해외 25건입니다.

- **있음**: 주된 경로를 막거나 찾는 코드(시험 통과) 또는 바로 쓸 수 있는 문서가 이 저장소에 있다
- **일부**: 점검표와 설정 예시만 있거나, 코드가 문제의 일부만 다룬다
- **없음**: 이 저장소에 대비책이 없다
- **모름**: 무엇이 대비책인지 Opus 5.6도 모른다

### 업종별로 많았던 문제

우리와 비슷한 회사에서 많았던 문제부터 확인하세요. 한국과 해외의 사고를 합쳐 가장 많은 세 가지를 적었습니다.

| 업종 | 한국 | 해외 | 많았던 문제 |
|---|---:|---:|---|
| 쇼핑몰과 판매 | 39 | 34 | [P11](#p11) 위탁업체와 유지보수 업체 18건, [P19](#p19) 기록과 탐지 부족 17건, [P18](#p18) 필요 없는 정보를 오래 보관 16건 |
| 작은 서비스업과 단체 | 24 | 15 | [P04](#p04) 관리자 화면과 업무 계정이 뚫림 14건, [P19](#p19) 기록과 탐지 부족 12건, [P11](#p11) 위탁업체와 유지보수 업체 11건 |
| IT 업체, 소프트웨어, 클라우드 | 34 | 60 | [P11](#p11) 위탁업체와 유지보수 업체 54건, [P06](#p06) 접속키와 토큰 유출 27건, [P19](#p19) 기록과 탐지 부족 22건 |
| 병원과 의료 | 12 | 20 | [P11](#p11) 위탁업체와 유지보수 업체 12건, [P19](#p19) 기록과 탐지 부족 12건, [P04](#p04) 관리자 화면과 업무 계정이 뚫림 8건 |
| 학교와 교육 | 27 | 11 | [P19](#p19) 기록과 탐지 부족 13건, [P04](#p04) 관리자 화면과 업무 계정이 뚫림 12건, [P11](#p11) 위탁업체와 유지보수 업체 10건 |
| 금융과 결제 | 22 | 26 | [P19](#p19) 기록과 탐지 부족 13건, [P11](#p11) 위탁업체와 유지보수 업체 12건, [P01](#p01) 남의 정보가 열리는 조회 기능 9건 |
| 가상자산 | 3 | 5 | [P22](#p22) 돈과 가상자산 무단 이체 6건, [P06](#p06) 접속키와 토큰 유출 3건, [P08](#p08) 직원 PC 감염과 사칭 2건 |
| 제조와 건설 | 13 | 8 | [P16](#p16) 랜섬웨어와 백업 9건, [P32](#p32) 긴 중단을 버틸 준비 부족 6건, [P04](#p04) 관리자 화면과 업무 계정이 뚫림 5건 |
| 교통, 물류, 여행, 여가 | 6 | 15 | [P11](#p11) 위탁업체와 유지보수 업체 8건, [P04](#p04) 관리자 화면과 업무 계정이 뚫림 4건, [P08](#p08) 직원 PC 감염과 사칭 4건 |
| 채용과 인사 | 5 | 1 | [P04](#p04) 관리자 화면과 업무 계정이 뚫림 2건, [P17](#p17) 평문 저장과 약한 암호화 2건, [P18](#p18) 필요 없는 정보를 오래 보관 2건 |
| 콘텐츠, 언론, 커뮤니티 | 17 | 4 | [P18](#p18) 필요 없는 정보를 오래 보관 7건, [P04](#p04) 관리자 화면과 업무 계정이 뚫림 6건, [P02](#p02) SQL 삽입 3건 |
| 통신 | 7 | 6 | [P19](#p19) 기록과 탐지 부족 6건, [P20](#p20) 늦은 신고와 증거 훼손 4건, [P26](#p26) 휴대전화 인증과 소액결제 4건 |
| 전기, 가스, 수도 | 1 | 6 | [P19](#p19) 기록과 탐지 부족 3건, [P08](#p08) 직원 PC 감염과 사칭 2건, [P11](#p11) 위탁업체와 유지보수 업체 2건 |
| 공공기관 | 30 | 18 | [P19](#p19) 기록과 탐지 부족 22건, [P01](#p01) 남의 정보가 열리는 조회 기능 11건, [P04](#p04) 관리자 화면과 업무 계정이 뚫림 8건 |
| 보안 회사 | 2 | 3 | [P06](#p06) 접속키와 토큰 유출 3건, [P08](#p08) 직원 PC 감염과 사칭 2건, [P13](#p13) 업데이트하지 않은 서버와 잊힌 서버 2건 |
| 여러 업종과 그 밖 | 31 | 12 | [P04](#p04) 관리자 화면과 업무 계정이 뚫림 8건, [P06](#p06) 접속키와 토큰 유출 7건, [P14](#p14) 공개 설정 실수 7건 |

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

**관련 사고**: [한국 41건](korea/BY_PROBLEM.md#p01), [해외 15건](world/BY_PROBLEM.md#p01), [개인정보보호위원회 결정 11건](KOREA_DECISIONS_2025_2026.md#p01). 최근에 한국에서 알려진 사고:

- 2026-12-31 [소노인터내셔널 예약정보 노출](korea/2026-12.md#sono-international-2026-permission)
- 2026-12-30 [권한을 확인하지 않는 API로 회원정보 대량 조회](korea/2026-12.md#kisa-2026-h2-api-authorization)
- 2026-12-30 [렛유인 회원관리 기능을 통한 회원 명단 유출](korea/2026-12.md#letuin-2026-member-list)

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

**관련 사고**: [한국 24건](korea/BY_PROBLEM.md#p02), [해외 8건](world/BY_PROBLEM.md#p02), [개인정보보호위원회 결정 1건](KOREA_DECISIONS_2025_2026.md#p02). 최근에 한국에서 알려진 사고:

- 2026-12-30 [ERP 서버가 공격받은 지 하루 만에 랜섬웨어 감염](korea/2026-12.md#kisa-2026-h2-erp-mssql-ransomware)
- 2026-12-30 [SQL 삽입 사고 8건과 관리자 문자 기능 악용](korea/2026-12.md#kisa-2026-h2-sqli-sms-abuse)
- 2026-12-28 [매트릭스클라우드 콜센터 솔루션 해킹](korea/2026-12.md#matrixcloud-2026-callback)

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

**관련 사고**: [한국 6건](korea/BY_PROBLEM.md#p03), [해외 7건](world/BY_PROBLEM.md#p03), [개인정보보호위원회 결정 2건](KOREA_DECISIONS_2025_2026.md#p03). 최근에 한국에서 알려진 사고:

- 2025-12-02 [G마켓 간편결제 무단 결제](korea/2025.md#gmarket-2025-smilepay-fraud)
- 2025-04-12 [티머니 카드&페이 계정 대입 공격](korea/2025.md#tmoney-2025-credential-stuffing)
- 2025-03-21 [올리브영 온라인몰 계정 대입 공격](korea/2025.md#oliveyoung-2025-credential-stuffing)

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

**관련 사고**: [한국 55건](korea/BY_PROBLEM.md#p04), [해외 50건](world/BY_PROBLEM.md#p04), [개인정보보호위원회 결정 16건](KOREA_DECISIONS_2025_2026.md#p04). 최근에 한국에서 알려진 사고:

- 2026-12-31 [대학교재 출판사 홈페이지 관리자 화면 무단 접속](korea/2026-12.md#green-publisher-2026-plain-passwords)
- 2026-12-31 [KFC코리아 그룹웨어 무단 접속과 급여 문서 유출](korea/2026-12.md#kfc-korea-2026-groupware)
- 2026-12-30 [권한을 확인하지 않는 API로 회원정보 대량 조회](korea/2026-12.md#kisa-2026-h2-api-authorization)

### <a id="p05"></a>P05 원격접속과 VPN

재택근무나 유지보수를 위해 열어 둔 VPN, 원격 데스크톱, SSH(글자로 명령을 넣어 서버를 다루는 원격접속)로 들어온다. 비밀번호만 쓰거나 장비의 보안 업데이트를 미룬 곳이 당한다.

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

**관련 사고**: [한국 9건](korea/BY_PROBLEM.md#p05), [해외 28건](world/BY_PROBLEM.md#p05), [개인정보보호위원회 결정 2건](KOREA_DECISIONS_2025_2026.md#p05). 최근에 한국에서 알려진 사고:

- 2026-12-09 [KISA 침해사고 급증 기업 점검 권고](korea/2026-12.md#kisa-2026-credential-api-advisory)
- 2026-12-08 [병·의원 대상 나이트스파이어 랜섬웨어](korea/2026-12.md#small-clinics-2026-nightspire)
- 2026-12-03 [에어스메디컬 원격지원 경로로 고객지원 메일·파일 유출](korea/2026-12.md#airsmed-2026-remote-support)

### <a id="p06"></a>P06 접속키와 토큰 유출

클라우드 접속키, 깃허브 토큰, API 키가 소스코드, 개발자 PC, 협력업체에서 빠져나간다. 공격자는 뚫을 필요 없이 정상 접속한다.

**먼저 할 일**

- 점검 도구로 소스코드와, 코드의 바뀐 기록(Git)에 적힌 키를 찾는다.
- 찾은 키는 지우는 것으로 끝내지 않고 폐기한 뒤 새로 발급한다. 지워도 코드의 바뀐 기록(Git)에는 남는다.
- 오래 쓰는 키 대신 자동으로 만료되는 임시 키를 쓴다. 안 되면 접속 주소와 권한을 좁힌다.
- 키마다 담당자와 만든 날을 목록에 적고, 퇴사나 계약 종료 때 바꾼다.

**이 저장소의 대비책: 있음**

- [`secret_scan.py`](../reference/ops-python/secret_scan.py) `def scan_history`: 코드와, 코드의 바뀐 기록(Git)에서 키를 찾는다
- [`sme_ops_check.py`](../reference/ops-python/sme_ops_check.py) `def _secret_rules`: 바꿀 때가 지났거나 만료된 키, 코드나 메신저에 둔 키를 알려 준다
- [`inventory.example.json`](../templates/sme-ops/inventory.example.json) `last_rotated`: 키 목록 예시
- [`logMask.js`](../reference/backend-node/logMask.js) `maskText`: 기록에 키와 비밀번호가 남지 않게 가린다
- [`APP_BEFORE_RELEASE.md`](../templates/sme-ops/APP_BEFORE_RELEASE.md) `## 3. 누구나 내려받는 파일에 든 키`: 손님이 내려받는 화면 파일에 비밀 키가 들어 있는지 찾는 법. 브라우저에 두어도 되는 키와 안 되는 키의 구별은 2장에 있다
- 모자란 점: 새어 나간 키가 이미 쓰였는지는 클라우드의 접속 기록을 사람이 봐야 안다. 자동으로 확인하는 코드는 없다.

**관련 사고**: [한국 25건](korea/BY_PROBLEM.md#p06), [해외 36건](world/BY_PROBLEM.md#p06). 최근에 한국에서 알려진 사고:

- 2026-12-31 [헬스앤유 접근 키 도용과 건강기록 유출](korea/2026-12.md#sevenelec-2026-access-key)
- 2026-12-31 [서울대 구글 메일 유지보수 업체 해킹](korea/2026-12.md#snu-2026-mail-vendor)
- 2026-12-29 [네오위즈 피망 클라우드 저장소 유출](korea/2026-12.md#neowiz-2026-cloud-key)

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

**관련 사고**: [한국 5건](korea/BY_PROBLEM.md#p07), [해외 5건](world/BY_PROBLEM.md#p07). 최근에 한국에서 알려진 사고:

- 2026-12-30 [브이엔티지 개발 서버 인증정보 악용, 세아그룹 계열사 임직원 정보 유출](korea/2026-12.md#vntg-2026-dev-server)
- 2025-11 [쿠팡 인증 서명키 탈취와 대규모 개인정보 유출](korea/2025.md#coupang-2025-signing-key)
- 2025-09-04 [KT 불법 초소형 기지국과 무단 소액결제](korea/2025.md#kt-2025-femtocell-micropayment)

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

**관련 사고**: [한국 9건](korea/BY_PROBLEM.md#p08), [해외 35건](world/BY_PROBLEM.md#p08), [개인정보보호위원회 결정 2건](KOREA_DECISIONS_2025_2026.md#p08). 최근에 한국에서 알려진 사고:

- 2026-11-24 [개인정보위 직원을 사칭한 유출 통지 메일 주의](korea/2026.md#pipc-2026-impersonation-mail)
- 2026-07-16 [AI 개발도구로 위장한 악성코드](korea/2026.md#kisa-2026-fake-ai-dev-tools)
- 2026-04-16 [IT 유지보수업체를 거친 중소기업 랜섬웨어](korea/2026.md#midnight-endpoint-2026-sme-ransomware)

### <a id="p09"></a>P09 클라우드 서비스(SaaS) 권한을 속여 얻기

전산 담당자를 사칭한 전화로 직원이 외부 앱 연결을 허용하게 만든다. 비밀번호를 몰라도 고객관리 서비스의 자료를 통째로 내려받는다.

**먼저 할 일**

- 외부 앱 연결은 관리자만 승인할 수 있게 바꾼다.
- 회사 주소에서만 로그인되게 하고, 대량 내보내기를 막거나 알림을 켠다.
- 연결된 앱 목록을 분기마다 보고 쓰지 않는 것을 끊는다.

**이 저장소의 대비책: 일부**

- [`STAFF_AND_SAAS.md`](../templates/sme-ops/STAFF_AND_SAAS.md) `## 3. 클라우드 서비스(SaaS) 설정`: SaaS 설정 점검표
- 모자란 점: 서비스마다 메뉴가 달라 자동으로 점검하는 코드는 없다.

**관련 사고**: [한국 1건](korea/BY_PROBLEM.md#p09), [해외 2건](world/BY_PROBLEM.md#p09), [개인정보보호위원회 결정 1건](KOREA_DECISIONS_2025_2026.md#p09). 최근에 한국에서 알려진 사고:

- 2025-05-12 [디올·티파니·루이비통 고객관리 SaaS 유출](korea/2025.md#lvmh-brands-2025-saas)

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

**관련 사고**: [한국 6건](korea/BY_PROBLEM.md#p10), [해외 9건](world/BY_PROBLEM.md#p10), [개인정보보호위원회 결정 3건](KOREA_DECISIONS_2025_2026.md#p10). 최근에 한국에서 알려진 사고:

- 2026-12-09 [KISA 침해사고 급증 기업 점검 권고](korea/2026-12.md#kisa-2026-credential-api-advisory)
- 2025-12-23 [신한카드 가맹점 대표자 정보 내부 유출](korea/2025.md#shinhan-card-2025-merchant-insider)
- 2025-11 [쿠팡 인증 서명키 탈취와 대규모 개인정보 유출](korea/2025.md#coupang-2025-signing-key)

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

**관련 사고**: [한국 59건](korea/BY_PROBLEM.md#p11), [해외 85건](world/BY_PROBLEM.md#p11), [개인정보보호위원회 결정 6건](KOREA_DECISIONS_2025_2026.md#p11). 최근에 한국에서 알려진 사고:

- 2026-12-31 [메일 발송 대행사 서버 불법 접근과 고객사의 유출 가능성 안내](korea/2026-12.md#cheomsoft-2026-mymailer)
- 2026-12-31 [8년 전 행사 신청 자료가 다른 기관 서버에서 발견됨](korea/2026-12.md#donga-univ-2026-marathon-data)
- 2026-12-31 [물류대행사 시스템 침해와 쇼핑몰 고객 배송정보 유출](korea/2026-12.md#fassto-2026-fulfillment-wms)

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

**관련 사고**: [한국 3건](korea/BY_PROBLEM.md#p12), [해외 16건](world/BY_PROBLEM.md#p12). 최근에 한국에서 알려진 사고:

- 2026-11-17 [다우오피스 PC 메신저 업데이트로 악성 파일 배포](korea/2026.md#daouoffice-2026-messenger-update)
- 2026-05-27 [Codex 웹 UI를 내세운 npm 패키지의 토큰 탈취](korea/2026.md#codexui-android-2026-npm-token-theft)
- 2026-05-20 [Trivy·TanStack 등 개발도구 연쇄 공급망 공격](korea/2026.md#kisa-2026-trivy-tanstack-supply-chain)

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

**관련 사고**: [한국 16건](korea/BY_PROBLEM.md#p13), [해외 40건](world/BY_PROBLEM.md#p13), [개인정보보호위원회 결정 4건](KOREA_DECISIONS_2025_2026.md#p13). 최근에 한국에서 알려진 사고:

- 2026-12-18 [한컴위드, 쓰지 않던 이메일 백업 서버에서 메일 사본 유출](korea/2026-12.md#hancomwith-2026-unused-mail-backup)
- 2026-12-09 [윈도우 웹서버 결함(NemesIIS) 업데이트와 침입 흔적 점검](korea/2026-12.md#kisa-2026-nemesiis-iis)
- 2026-12-08 [병·의원 대상 나이트스파이어 랜섬웨어](korea/2026-12.md#small-clinics-2026-nightspire)

### <a id="p14"></a>P14 공개 설정 실수

저장소, 데이터베이스, 개발 서버, 관리자 화면이 로그인 없이 열려 있다. 주소만 알면 누구나 볼 수 있다.

**먼저 할 일**

- 로그아웃한 브라우저로 우리 서비스의 주소를 하나씩 열어 본다.
- 점검 도구로 설정 파일, 백업 파일, 관리자 화면이 보이는지 확인한다.
- 홈페이지 폴더 안에 DB 사본, 압축 파일, 설정 파일이 남아 있는지 점검 도구로 찾는다. 사본은 지우지 말고 바로 폴더 밖으로 옮긴 뒤, 이미 내려받은 사람이 있는지 접속기록을 본다.
- 저장소와 DB는 비공개를 기본으로 두고, 공개할 것만 예외로 연다.
- 브라우저가 데이터베이스에 바로 연결되는 앱(Supabase, Firebase)은 표마다 누가 볼 수 있는지 규칙을 건다.
- 시험 서버와 직원용 화면도 로그인 없이 열리지 않는지 본다.

**법이 이미 요구하는 것**

- [안전성 확보조치 기준 제6조 제3항](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80): 개인정보가 홈페이지 등에서 권한 없는 사람에게 공개되거나 유출되지 않게 조치해야 한다.

**이 저장소의 대비책: 있음**

- [`outside_check.py`](../reference/ops-python/outside_check.py) `def check_page`: 로그인 없이 열리는 것을 밖에서 확인한다
- [`outside-check.example.json`](../templates/sme-ops/outside-check.example.json) `"pages"`: 점검할 주소 목록 예시
- [`web_folder_check.py`](../reference/ops-python/web_folder_check.py) `def check_folder`: 홈페이지 폴더에 있으면 안 되는 DB 사본, 압축 파일, 비밀번호가 적힌 설정 파일, 관리 도구를 찾는다
- [`reverse-proxy-hardened.conf`](../templates/nginx/reverse-proxy-hardened.conf) `Also refuse database files`: 폴더에 남은 DB 파일(압축한 shop.sql.gz도), 옛 사본, 설정 파일(.inc, .ini 등)을 서버가 내주지 않게 한다. 손님에게 줄 수도 있는 다른 압축 파일은 막지 않는다
- [`leftover-files.htaccess`](../templates/apache/leftover-files.htaccess) `<FilesMatch`: 위와 같은 규칙의 Apache용(.htaccess). 공식 문서를 보고 썼고, GitHub의 자동 검사에서 진짜 Apache 2.4로 시험한다. 임대 서버에서는 해 보지 못했다
- [`leftover-files.web.config`](../templates/iis/leftover-files.web.config) `<denyUrlSequences>`: 같은 일을 하는 윈도우 서버의 IIS용(web.config). IIS Express 10에서 시험했고, 진짜 윈도우 서버에서는 해 보지 못했다
- [`postgres-open-check.sql`](../templates/sme-ops/postgres-open-check.sql) `-- 2. Supabase의 파일 창고(Storage)`: Supabase에서 누구나 내려받을 수 있는 파일 창고를 찾는다. 파일을 통째로 실행하면 이 부분은 돌지 않으니 따로 실행한다
- [`postgres-open-check.sql`](../templates/sme-ops/postgres-open-check.sql) `-- 1. 표, 규칙, 뷰, 함수`: RLS(줄마다 누가 볼지 정하는 규칙)가 꺼져 누구나 볼 수 있는 표를 찾는다
- 모자란 점: 밖에서 보는 도구는 적어 준 주소만, 안에서 보는 도구는 적어 준 폴더만, SQL 파일은 연결한 DB 하나만 확인한다. Firebase의 규칙은 사람이 직접 읽어야 한다. 어디에 있는지 모르는 저장소나 서버는 찾지 못한다.

**관련 사고**: [한국 20건](korea/BY_PROBLEM.md#p14), [해외 13건](world/BY_PROBLEM.md#p14), [개인정보보호위원회 결정 9건](KOREA_DECISIONS_2025_2026.md#p14). 최근에 한국에서 알려진 사고:

- 2026-12-31 [경기도 장애인 기회소득 용역업체 침해](korea/2026-12.md#gyeonggi-2026-disability-vendor)
- 2026-12-30 [홈페이지 폴더에 남은 DB 백업 파일 유출 7건](korea/2026-12.md#kisa-2026-h2-db-dump-webroot)
- 2026-12-30 [브이엔티지 개발 서버 인증정보 악용, 세아그룹 계열사 임직원 정보 유출](korea/2026-12.md#vntg-2026-dev-server)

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

**관련 사고**: [한국 16건](korea/BY_PROBLEM.md#p15), [해외 12건](world/BY_PROBLEM.md#p15), [개인정보보호위원회 결정 7건](KOREA_DECISIONS_2025_2026.md#p15). 최근에 한국에서 알려진 사고:

- 2026-12-29 [논문 검색 RISS 홈페이지 웹셸과 회원정보 유출](korea/2026-12.md#riss-2026-webshell)
- 2026-12-24 [엽기떡볶이 홈페이지 웹서버 침입과 회원정보 유출 가능성](korea/2026-12.md#yupdduk-2026-iis-webserver)
- 2026-12-09 [윈도우 웹서버 결함(NemesIIS) 업데이트와 침입 흔적 점검](korea/2026-12.md#kisa-2026-nemesiis-iis)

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

**관련 사고**: [한국 30건](korea/BY_PROBLEM.md#p16), [해외 41건](world/BY_PROBLEM.md#p16), [개인정보보호위원회 결정 5건](KOREA_DECISIONS_2025_2026.md#p16). 최근에 한국에서 알려진 사고:

- 2026-12-30 [ERP 서버가 공격받은 지 하루 만에 랜섬웨어 감염](korea/2026-12.md#kisa-2026-h2-erp-mssql-ransomware)
- 2026-12-25 [리테일테크 유지보수·개발용 DB 랜섬웨어](korea/2026-12.md#retailtech-2026-maintenance-db)
- 2026-12-14 [본죽 운영사 랜섬웨어](korea/2026-12.md#bonif-2026-ransomware)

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

**관련 사고**: [한국 36건](korea/BY_PROBLEM.md#p17), [해외 15건](world/BY_PROBLEM.md#p17), [개인정보보호위원회 결정 19건](KOREA_DECISIONS_2025_2026.md#p17). 최근에 한국에서 알려진 사고:

- 2026-12-31 [대학교재 출판사 홈페이지 관리자 화면 무단 접속](korea/2026-12.md#green-publisher-2026-plain-passwords)
- 2026-12-30 [홈페이지 폴더에 남은 DB 백업 파일 유출 7건](korea/2026-12.md#kisa-2026-h2-db-dump-webroot)
- 2026-12-28 [매트릭스클라우드 콜센터 솔루션 해킹](korea/2026-12.md#matrixcloud-2026-callback)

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

**관련 사고**: [한국 50건](korea/BY_PROBLEM.md#p18), [해외 42건](world/BY_PROBLEM.md#p18), [개인정보보호위원회 결정 8건](KOREA_DECISIONS_2025_2026.md#p18). 최근에 한국에서 알려진 사고:

- 2026-12-31 [8년 전 행사 신청 자료가 다른 기관 서버에서 발견됨](korea/2026-12.md#donga-univ-2026-marathon-data)
- 2026-12-31 [헬스앤유 접근 키 도용과 건강기록 유출](korea/2026-12.md#sevenelec-2026-access-key)
- 2026-12-30 [홈페이지 폴더에 남은 DB 백업 파일 유출 7건](korea/2026-12.md#kisa-2026-h2-db-dump-webroot)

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

**관련 사고**: [한국 76건](korea/BY_PROBLEM.md#p19), [해외 65건](world/BY_PROBLEM.md#p19), [개인정보보호위원회 결정 23건](KOREA_DECISIONS_2025_2026.md#p19). 최근에 한국에서 알려진 사고:

- 2026-12-29 [글로우픽 프로필 페이지의 개인정보 자동 수집](korea/2026-12.md#glowpick-2026-profile-api)
- 2026-12-29 [서울대 자유전공학부 학생 자료, 깃허브 공개 저장소에 약 23개월 노출](korea/2026-12.md#snu-2025-github-student-file)
- 2026-12-28 [의사단체 홈페이지에 외부인이 만든 관리자 계정](korea/2026-12.md#kma-2026-rogue-admin-account)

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

**관련 사고**: [한국 45건](korea/BY_PROBLEM.md#p20), [해외 13건](world/BY_PROBLEM.md#p20), [개인정보보호위원회 결정 45건](KOREA_DECISIONS_2025_2026.md#p20). 최근에 한국에서 알려진 사고:

- 2026-10-29 [시놀로지 NAS를 노린 랜섬웨어](korea/2026.md#kisa-2026-h2-nas-ransomware)
- 2026-10-26 [자동화 도구와 AI를 이용한 학원·병원·골프장 등 90여 곳 해킹 사건](korea/2026.md#seoul-police-2026-ai-90-firms)
- 2026-06-03 [티빙 접속키 탈취와 계정정보 유출](korea/2026.md#tving-2026-access-key)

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

**관련 사고**: [한국 14건](korea/BY_PROBLEM.md#p21), [해외 3건](world/BY_PROBLEM.md#p21), [개인정보보호위원회 결정 29건](KOREA_DECISIONS_2025_2026.md#p21). 최근에 한국에서 알려진 사고:

- 2026-12-29 [서울대 자유전공학부 학생 자료, 깃허브 공개 저장소에 약 23개월 노출](korea/2026-12.md#snu-2025-github-student-file)
- 2026-12-29 [토스증권 공개 설문에 지급 명단 조회 기능이 잘못 연결돼 유출](korea/2026-12.md#toss-securities-2026-survey-list)
- 2026-12-17 [근로복지공단, 파일을 잘못 첨부해 2만 4천여 명 정보 유출](korea/2026-12.md#kcomwel-2026-wrong-attachment)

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

**관련 사고**: [한국 8건](korea/BY_PROBLEM.md#p22), [해외 11건](world/BY_PROBLEM.md#p22). 최근에 한국에서 알려진 사고:

- 2026-11-02 [중소 금융업체 자금 탈취(이나인페이·줌펀드·페이허브 등)](korea/2026.md#inainpay-zoomfund-2026-theft)
- 2026-02-27 [국세청 압류 코인 복구문구 노출](korea/2026.md#nts-2026-mnemonic-exposure)
- 2026-02-13 [강남경찰서 보관 비트코인 유출](korea/2026.md#gangnam-police-2026-btc-loss)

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

**관련 사고**: [한국 2건](korea/BY_PROBLEM.md#p23), [해외 6건](world/BY_PROBLEM.md#p23). 최근에 한국에서 알려진 사고:

- 2026-12-06 [LG에너지솔루션 전 세계 공장 가동 중단](korea/2026-12.md#lg-energy-solution-2026-shutdown)
- 2025-09-26 [국가정보자원관리원 화재와 G드라이브 자료 소실](korea/2025.md#nirs-2025-datacenter-fire)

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

**관련 사고**: [한국 5건](korea/BY_PROBLEM.md#p24), [해외 4건](world/BY_PROBLEM.md#p24). 최근에 한국에서 알려진 사고:

- 2025-11-30 [가정·업소 IP카메라 12만 대 해킹](korea/2025.md#ip-camera-2025-120k)
- 2025-07-14 [SGI서울보증 랜섬웨어](korea/2025.md#sgi-seoul-guarantee-2025-ransomware)
- 2025-07-10 [인터넷에 열려 있던 CCTV 녹화기 175곳](korea/2025.md#pipc-2025-175-camera-recorders)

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

**관련 사고**: [한국 4건](korea/BY_PROBLEM.md#p25), [해외 4건](world/BY_PROBLEM.md#p25). 최근에 한국에서 알려진 사고:

- 2026-07-16 [AI 개발도구로 위장한 악성코드](korea/2026.md#kisa-2026-fake-ai-dev-tools)
- 2026-05-27 [Codex 웹 UI를 내세운 npm 패키지의 토큰 탈취](korea/2026.md#codexui-android-2026-npm-token-theft)
- 2026-05-07 [바이브코딩 앱 대량 공개 노출](korea/2026.md#vibe-coded-apps-2026-public-exposure)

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

**관련 사고**: [한국 2건](korea/BY_PROBLEM.md#p26), [해외 3건](world/BY_PROBLEM.md#p26). 최근에 한국에서 알려진 사고:

- 2026-08-31 [엔라이즈 데이팅 앱 '위피' 본인인증 취약점](korea/2026.md#nrise-2023-phone-auth)
- 2025-09-04 [KT 불법 초소형 기지국과 무단 소액결제](korea/2025.md#kt-2025-femtocell-micropayment)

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

**관련 사고**: [한국 1건](korea/BY_PROBLEM.md#p27), [해외 11건](world/BY_PROBLEM.md#p27). 최근에 한국에서 알려진 사고:

- 2025-09-29 [이메일 해킹으로 무역대금 계좌를 속이는 사기 통계](korea/2025.md#fss-2025-trade-email-fraud)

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

**관련 사고**: [한국 5건](korea/BY_PROBLEM.md#p28), [해외 10건](world/BY_PROBLEM.md#p28), [개인정보보호위원회 결정 5건](KOREA_DECISIONS_2025_2026.md#p28). 최근에 한국에서 알려진 사고:

- 2026-12-01 [페이소프트 정기결제 동의서 이미지 유출](korea/2026-12.md#paysoft-2026-consent-images)
- 2026-11-29 [망고페이 청구·결제 내역이 2주 사이 세 번 유출](korea/2026.md#mangopay-2026-password-reset)
- 2025-06-07 [한국연구재단 JAMS 회원정보 유출](korea/2025.md#nrf-jams-2025-password-reset)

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

**관련 사고**: [한국 3건](korea/BY_PROBLEM.md#p29), [해외 8건](world/BY_PROBLEM.md#p29). 최근에 한국에서 알려진 사고:

- 2026-11-24 [토큰포스트 관리자 계정 탈취와 화면 스크립트 변조](korea/2026.md#tokenpost-2026-admin-script)
- 2026-07-05 [온라인 쇼핑몰에 끼워 넣은 가짜 결제창](korea/2026.md#fss-2026-fake-checkout-shops)
- 2023-08-18 [골프용품 쇼핑몰 로그인 화면 변조](korea/2025.md#s-bridge-golfshop-2023-fake-login)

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

**관련 사고**: [한국 1건](korea/BY_PROBLEM.md#p30), [해외 13건](world/BY_PROBLEM.md#p30). 최근에 한국에서 알려진 사고:

- 2026-12-28 [도용된 제미나이 API 키로 하루 2,212만 원 청구](korea/2026-12.md#gemini-api-key-2026-stolen-bill)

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

**관련 사고**: [한국 11건](korea/BY_PROBLEM.md#p31), [해외 16건](world/BY_PROBLEM.md#p31), [개인정보보호위원회 결정 1건](KOREA_DECISIONS_2025_2026.md#p31). 최근에 한국에서 알려진 사고:

- 2026-12-31 [서울대 구글 메일 유지보수 업체 해킹](korea/2026-12.md#snu-2026-mail-vendor)
- 2026-12-28 [매트릭스클라우드 콜센터 솔루션 해킹](korea/2026-12.md#matrixcloud-2026-callback)
- 2026-12-27 [토스 임직원 정보 유출(외부 보안업체 경유)](korea/2026-12.md#toss-2026-security-vendor)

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

**관련 사고**: [한국 5건](korea/BY_PROBLEM.md#p32), [해외 33건](world/BY_PROBLEM.md#p32). 최근에 한국에서 알려진 사고:

- 2026-12-14 [본죽 운영사 랜섬웨어](korea/2026-12.md#bonif-2026-ransomware)
- 2026-12-06 [LG에너지솔루션 전 세계 공장 가동 중단](korea/2026-12.md#lg-energy-solution-2026-shutdown)
- 2026-11-26 [다나와 서비스 중단과 쇼핑몰 제작 서비스 메이크샵 회원정보 유출](korea/2026.md#connectwave-2026-danawa-makeshop)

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

**관련 사고**: [한국 8건](korea/BY_PROBLEM.md#p33), [해외 22건](world/BY_PROBLEM.md#p33), [개인정보보호위원회 결정 2건](KOREA_DECISIONS_2025_2026.md#p33). 최근에 한국에서 알려진 사고:

- 2026-12-26 [기프트코인 옛 관리자 계정과 회원 검색 기능 악용](korea/2026-12.md#giftcoin-2026-old-admin)
- 2026-12-17 [콴다 시험 대비 자료·내부 도구·테스트 서버에서 회원정보 유출](korea/2026-12.md#qanda-2026-test-server)
- 2026-12-09 [안 쓰던 관리자 계정으로 시작된 회원정보 유출](korea/2026-12.md#seoul-health-support-2026-unused-admin)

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

**관련 사고**: [한국 11건](korea/BY_PROBLEM.md#p34), [해외 5건](world/BY_PROBLEM.md#p34), [개인정보보호위원회 결정 3건](KOREA_DECISIONS_2025_2026.md#p34). 최근에 한국에서 알려진 사고:

- 2026-12-25 [KSNET 가맹점용 웹 서비스의 인증 약점으로 카드번호 유출](korea/2026-12.md#ksnet-2026-webedi)
- 2026-12-20 [직무능력 홈페이지에서 이용자 8만여 명 정보 유출](korea/2026-12.md#hrdk-2026-ncs-no-auth)
- 2026-12-17 [콴다 시험 대비 자료·내부 도구·테스트 서버에서 회원정보 유출](korea/2026-12.md#qanda-2026-test-server)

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

**관련 사고**: [한국 2건](korea/BY_PROBLEM.md#p35), [해외 3건](world/BY_PROBLEM.md#p35), [개인정보보호위원회 결정 5건](KOREA_DECISIONS_2025_2026.md#p35). 최근에 한국에서 알려진 사고:

- 2026-01-02 [사무실 이사 중 분양계약서 사본을 쓰레기장에 버림](korea/2026.md#ga-development-2025-contracts-trash)
- 2024-09-25 [국가아동권리보장원 저장매체 분실 제재](korea/2025.md#ncrc-2026-lost-media)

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

**관련 사고**: [한국 3건](korea/BY_PROBLEM.md#p36), [해외 10건](world/BY_PROBLEM.md#p36), [개인정보보호위원회 결정 1건](KOREA_DECISIONS_2025_2026.md#p36). 최근에 한국에서 알려진 사고:

- 2026-12-30 [SQL 삽입 사고 8건과 관리자 문자 기능 악용](korea/2026-12.md#kisa-2026-h2-sqli-sms-abuse)
- 2024-11-04 [출판사 채용 메일함 도용 추정과 지원자에게 온 가짜 문자](korea/2025.md#catholic-publisher-2024-hr-mailbox)
- 2024-01-24 [국립항공박물관, 함께 쓰던 관리자 계정으로 회원정보 유출과 사칭 문자](korea/2025.md#aviation-museum-2024-shared-admin)

### <a id="p99"></a>P99 원인의 일부나 전부가 공개되지 않음

회사나 당국이 원인을 밝히지 않았거나, 아직 조사하고 있다. 정보가 어디서 나갔는지는 알지만 공격자가 어떻게 들어왔는지 모르는 사고도 여기에 넣었다.

**먼저 할 일**

- 우리가 쓰는 서비스의 사고라면 원인이 나올 때까지 기다리지 않는다. 그 서비스의 비밀번호와 키를 바꾸고, 발표가 나오면 할 일을 다시 본다.

**이 저장소의 대비책: 모름**

- 모자란 점: 원인을 모르므로 어떤 대비책이 맞는지 적을 수 없다.
- **Opus 5.6도 모르는 것:** 이 사고들을 무엇으로 막을 수 있었는지.

**관련 사고**: [한국 90건](korea/BY_PROBLEM.md#p99), [해외 45건](world/BY_PROBLEM.md#p99), [개인정보보호위원회 결정 4건](KOREA_DECISIONS_2025_2026.md#p99). 최근에 한국에서 알려진 사고:

- 2026-12-31 [메일 발송 대행사 서버 불법 접근과 고객사의 유출 가능성 안내](korea/2026-12.md#cheomsoft-2026-mymailer)
- 2026-12-31 [물류대행사 시스템 침해와 쇼핑몰 고객 배송정보 유출](korea/2026-12.md#fassto-2026-fulfillment-wms)
- 2026-12-31 [대학교재 출판사 홈페이지 관리자 화면 무단 접속](korea/2026-12.md#green-publisher-2026-plain-passwords)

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
| 정부 종합대책(2026년 12월 18일) | 계획. 점검은 2027년 1분기까지 | 아직 법이 아니라 계획이다. 회사가 필요 없는 계정과 권한, 안 쓰는 홈페이지와 API, 고치지 않은 약점, 기간이 지난 개인정보를 2027년 1분기까지 스스로 점검하게 한다. 네 가지를 이 저장소로 점검하는 법은 [여기](../templates/sme-ops/README.md#정부가-2027년-3월까지-점검하라고-한-네-가지)에 있다. 해킹과 개인정보 유출을 한 번에 신고하는 창구를 2027년에 시범으로 열고, 비영리단체에도 해킹 신고 의무를 지운다. 증거를 숨기거나 고치면 매출액의 3%까지 과징금을 물리는 제도도 만든다. 미리 투자하거나 빨리 대응한 회사의 과징금은 줄인다. 작은 회사의 사고 수습을 돕는 긴급 지원도 계획에 있다. | [개인정보보호위원회](https://www.pipc.go.kr/np/cop/bbs/selectBoardArticle.do?bbsId=BS074&mCode=C020010000&nttId=12740) |
| 정보보호 공시 대상 확대 | 2027-01-01 | 코스피·코스닥 상장사와 ISMS 인증 의무 기업으로 넓어졌다. 소기업은 2029-01-01부터다. | [IT·개인정보·데이터 법률노트](https://datalaw.kr/posts/info-security-disclosure-expansion-2027/) |
| ISMS-P 인증 의무화 | 2027-07-01 | 주요 개인정보처리자는 2028년 말까지 인증을 받아야 한다고 정부가 설명했다. 누가 대상인지는 2027년 상반기에 시행령으로 정할 예정이다. | [대한민국 정책브리핑](https://www.korea.kr/briefing/policyBriefingView.do?newsId=156781112) |
| 인공지능기본법 | 2026-01-22 | 생성형 AI를 서비스에 넣으면 이용자에게 알리고 결과물에 표시해야 할 수 있다. 과태료는 계도기간이 끝난 뒤 부과한다. 계도기간이 언제 끝나는지는 찾지 못했다. | [IT·개인정보·데이터 법률노트](https://datalaw.kr/posts/ai-basic-law-grace-period-penalty/) |
| 전자금융거래법 개정안 | 정해지지 않음 | 해킹 과징금 상한을 매출액의 3%까지 올리는 안이 국회에 있다. 2026-12-08 소위원회에서 처리되지 않았다. | [서울신문](https://www.seoul.co.kr/news/economy/2026/12/08/20261208500301) |
| 랜섬웨어 복구 지원 | 2026-07 | 정부 지원으로 중소 제조사 두 곳이 돈을 내지 않고 파일을 모두 되살렸다. 바로 신고하고 감염된 시스템을 보존해야 가능성이 커진다. 모든 랜섬웨어가 풀리는 것은 아니다. | [전자신문](https://www.etnews.com/20260706000410) |
| KISA의 점검과 기술 지원 | 2027-01-02 확인 | 침입 흔적을 찾는 프로그램, 서버와 홈페이지 점검, 원인 분석, 디도스 대피소가 있다. 누가 쓸 수 있고 어디에 전화하는지는 [여기](../templates/sme-ops/FREE_HELP.md)에 모았다. | [KISA 보호나라](https://www.boho.or.kr/kr/subPage.do?menuNo=205002) |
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

2025년 1월 1일부터 2027년 1월 2일까지 공개되거나 처분이 나온 사고. 사고가 난 때나 처음 알려진 때는 더 이전일 수 있다. 검색한 날은 2026-12-31 \~ 2027-01-02입니다. 쓴 검색어 178개는 데이터 파일의 `coverage.searches`에 모두 있습니다.

- 전수 조사가 아니다. 2025년에 신고된 침해사고만 2,383건이고, 대부분은 회사 이름이 공개되지 않는다.
- 대기업과 공공기관 쪽으로 치우쳐 있다. 작은 가게, 병원, 학교, 교회, 협회의 사고를 한 번 더 찾아 넣었지만, 기사, 공식 결정문, 회사의 공지가 모두 없는 사고는 담지 못했다.
- 당국이 원인을 밝힌 사고 110건 가운데 17건은 당국의 글이 아니라 그것을 전한 기사로 확인했다.
- 2027년 1월 2일에 사고 273건을 모두 출처와 다시 비교해 220건을 고치거나 보탰다. 그 뒤에 나온 소식도 다시 찾았다. 고친 뒤 한국과 해외 기록 24건을 무작위로 골라 한 번 더 비교하니 9건에서 고칠 곳이 또 나왔다(처음 알려진 날, 빠진 소식과 유출 항목 등). 그 9건은 고쳤지만 나머지에도 비슷한 비율로 남아 있을 수 있다. 비교한 쪽도 쓴 쪽과 같은 AI 모델이라 같은 잘못을 함께 놓쳤을 수 있다. 인용하기 전에 원문을 직접 확인해야 한다.
- 2026년 12월 사고는 대부분 조사 중이라 원인과 규모가 바뀔 수 있다. 2027년에 새로 난 사고는 담지 못했다.
- "찾지 못함"은 없다는 뜻이 아니다. 조사 결과나 처분이 나왔는데 검색에 잡히지 않았을 수 있다.
- 유출 자료가 올라오는 사이트와 공격자의 채널은 보지 않았다.
- 개인정보위의 결정은 일부만 읽었다. 읽은 결정은 [결정 목록](KOREA_DECISIONS_2025_2026.md)에 한 줄씩 적었다. 큰 사고의 처분은 사고 목록의 "결과"에 있다.
- 다른 곳의 사고 일지와 결정 목록을 한국 사고 목록과 비교했다. 2025년 1월부터 2026년 11월 9일까지의 사고와 결정 가운데 약 224건이 그때 한국 사고 목록에 없었다. 그중 원인이 공개됐고 배울 점이 분명한 것만 더 넣었고, 나머지는 지금도 빠져 있다. 2025년에 났지만 처분이 아직 없는 사고가 특히 많이 빠져 있다.
- 디도스 공격과 시스템 장애는 국가정보자원관리원 화재처럼 크게 알려진 것 말고는 따로 검색하지 않았다.
- 법률 원문은 일부만 확인했다.
- AI가 자동으로 읽는 것을 거부하는 사이트가 있다(예: 쿠키뉴스, 노컷뉴스). 거부한다는 것을 안 뒤로는 열지 않았다. 그래서 처음 조사할 때 넣은 링크 가운데 일부는 다시 비교하지 못했다.

**이어서 찾을 곳**

- 2026년 7\~12월 사고 약 323건을 모은 일지. 여기에는 원인이 비교적 분명하거나 규모가 큰 것만 옮겼다. [www.coxnews.co.kr](https://www.coxnews.co.kr/news/articleView.html?idxno=7005)
- 개인정보위 처분 목록. 원인이 공식으로 확인된 사례를 더 찾을 수 있다. [datalaw.kr](https://datalaw.kr/sanctions)

**찾았지만 아직 정리하지 못한 사고 37건**

다른 사고를 확인하다가 찾은 것입니다. 링크한 글만 읽었고 다른 출처와 비교하지 않아서, 사고 목록과 개수에는 넣지 않았습니다. 원인이 공개된 것부터 정리해 주세요.

| 알려진 날 | 사고 | 원인 | 링크 |
|---|---|---|---|
| 2026-12-31 | 시흥산업진흥원, 새 시스템으로 옮긴 뒤 남겨 둔 옛 그룹웨어의 직원 메일 계정으로 침입 | 모름 | [www.kyeonggi.com](https://www.kyeonggi.com/article/20261231580253) |
| 2026-12-31 | 알뜰폰 모빙 회원 비밀번호 일괄 변경과 유심 주문정보 유출 | 공개됨 | [www.nbntv.co.kr](https://www.nbntv.co.kr/news/articleView.html?idxno=4030048) |
| 2026-12-30 | 삼진제약, 웹서비스의 SQL 삽입 취약점으로 업무 서버 데이터베이스에 불법 접근 | 공개됨 | [www.medipana.com](https://www.medipana.com/news/articleView.html?idxno=425514) |
| 2026-12-28 | 교보증권 로그인 없는 조회 서비스로 992명 정보 유출 | 모름 | [www.dailysecu.com](https://www.dailysecu.com/news/articleView.html?idxno=210565) |
| 2026-12-27 | 오리온 협력사 포털 해킹, 첨부파일의 주민등록번호 등 2,440건 유출 | 공개됨 | [www.yna.co.kr](https://www.yna.co.kr/view/AKR20261227016300030) |
| 2026-12-27 | 토스페이먼츠 내부 테스트 상점의 인증키로 결제·정산 내역 무단 조회 | 공개됨 | [www.creditnews.kr](https://www.creditnews.kr/news/articleView.html?idxno=34043) |
| 2026-12-23 | 웅진 전현직 임직원 정보와 업무시스템 비밀번호 유출 | 모름 | [www.dailysecu.com](https://www.dailysecu.com/news/articleView.html?idxno=210652) |
| 2026-12-21 | 크릭앤리버엔터테인먼트, 암호화하지 않은 비밀번호와 주민등록번호 유출 | 모름 | [www.itdaily.kr](https://www.itdaily.kr/news/articleView.html?idxno=243838) |
| 2026-12-18 | 경희대학교 포털과 학사·행정 시스템에 약 7시간 침입, 재학생과 졸업생의 주민등록번호 등 유출 | 모름 | [www.dongbuknews.com](https://www.dongbuknews.com/news/articleView.html?idxno=8022) |
| 2026-12-18 | 숙박 예약 관리업체 스테이매니지먼트의 내부 관리 시스템에 외부인 접근 | 모름 | [www.dailysecu.com](https://www.dailysecu.com/news/articleView.html?idxno=210528) |
| 2026-12-18 | 저축은행중앙회 광고심의시스템 해킹으로 회원사 직원 정보 유출 | 공개됨 | [www.enewstoday.co.kr](https://www.enewstoday.co.kr/news/articleView.html?idxno=2506329) |
| 2026-12-17 | 우리은행 제휴 서비스 신청 시스템 해킹, 직원 정보 등 1만 4,175건 유출 | 모름 | [www.yonhapnewstv.co.kr](https://www.yonhapnewstv.co.kr/news/AKR20261217133321oZH) |
| 2026-12-17 | 티머니모빌리티, 결제대행 관리자 화면에 외부인이 들어와 결제내역 8만 6,734건 유출 | 모름 | [www.itdaily.kr](https://www.itdaily.kr/news/articleView.html?idxno=243766) |
| 2026-12-16 | 인천공항 자회사 2곳의 임차 업무 서버 랜섬웨어 감염 | 모름 | [www.khan.co.kr](https://www.khan.co.kr/article/202612161359001) |
| 2026-12-04 | 심리상담 서비스 트로스트의 상담 내용과 감정일기 유출 | 모름 | [www.dailysecu.com](https://www.dailysecu.com/news/articleView.html?idxno=209965) |
| 2026-12-04 | 알뜰폰 이야기모바일 홈페이지 회원정보 유출 | 모름 | [www.nbntv.co.kr](https://www.nbntv.co.kr/news/articleView.html?idxno=4028490) |
| 2026-12-03 | 사이먼글로벌보험중개 단체보험 앱 침입, 해를 넘겨 확인 | 공개됨 | [www.dailysecu.com](https://www.dailysecu.com/news/articleView.html?idxno=209980) |
| 2026-11-26 | CJ올리브영 업무시스템 침입으로 임직원·협력사·고객 790명 정보와 회원번호 240만여 건 유출 | 모름 | [www.mt.co.kr](https://www.mt.co.kr/living/2026/11/28/2026112715044820766) |
| 2026-11-25 | 한국생산성본부 온라인 교육사이트, 첨부파일 기능의 취약점으로 악성 파일이 올라가 회원 정보 유출 가능성 | 공개됨 | [www.dailysecu.com](https://www.dailysecu.com/news/articleView.html?idxno=209732) |
| 2026-11-25 | 한국투자저축은행 모바일 홈페이지를 통한 고객 8만 6,433명 정보 유출 | 모름 | [www.newspim.com](https://www.newspim.com/news/view/20261125001186) |
| 2026-11-20 | 에이엠씨손해보험중개 보험금 청구 앱의 회원 명단과 청구 목록 유출 | 모름 | [www.dailysecu.com](https://www.dailysecu.com/news/articleView.html?idxno=209643) |
| 2026-11-20 | 컬리, 빼앗긴 인증정보로 업무시스템이 뚫려 상품 홍보 참여자 1만 699명 정보 유출 | 모름 | [www.yna.co.kr](https://www.yna.co.kr/view/AKR20261120157051030) |
| 2026-11-19 | 하나저축은행 모바일 웹 고객확인 창구를 통한 552명 정보 유출 | 모름 | [www.hankyung.com](https://www.hankyung.com/article/2026112476381) |
| 2026-11-16 | 지자체 망을 거친 정부 업무용 이메일 300여 개 계정 비정상 접속 | 공개됨 | [www.hankookilbo.com](https://www.hankookilbo.com/news/article/A2026111613560003927) |
| 2026-11-08 | SM엔터테인먼트 전자결재시스템 침입으로 주민등록번호와 계좌번호가 든 문서 유출 | 모름 | [www.mt.co.kr](https://www.mt.co.kr/stock/2026/11/08/2026110817245898827) |
| 2026-11-08 | 섹타나인 결제대행 서비스의 가맹점 관리자 계정 침해, 네 번의 공지 끝에 주민등록번호 등 14개 항목 유출 확인 | 공개됨 | [www.nbntv.co.kr](https://www.nbntv.co.kr/news/articleView.html?idxno=4029736) |
| 2026-10-29 | 국립부경대 등록금 수납관리시스템 해킹, 학생과 직원 5,108명의 이름·학번·수납액·가상계좌 유출 | 모름 | [news.knn.co.kr](https://news.knn.co.kr/news/article/193774) |
| 2026-10-29 | 진에어 회원정보 조회 API 공격으로 회원 1,454명 정보 유출 | 공개됨 | [www.bloter.net](https://www.bloter.net/news/articleView.html?idxno=677924) |
| 2026-10-23 | 항공 예약 시스템 업체 아마데우스를 통한 대한항공·아시아나항공 고객 예약정보 유출 | 공개됨 | [www.dailysecu.com](https://www.dailysecu.com/news/articleView.html?idxno=209037) |
| 2026-09-09 | 토스페이먼츠 가맹점 한 곳의 결제 연동키가 웹사이트에 노출돼 결제내역 4,131건 조회 | 공개됨 | [zdnet.co.kr](https://zdnet.co.kr/view/?no=20260909154618) |
| 2026-07-27 | 법원 직원의 메일 계정 하나가 뚫려 이메일 375개에 든 1,672명 정보 유출 | 모름 | [www.pipc.go.kr](https://www.pipc.go.kr/np/default/agenda.do?op=view&mCode=E030010000&idxId=2026-0529) |
| 2026-07-27 | 위믹스 재단, 다시 부를 수 있게 남은 초기화 기능으로 위믹스달러 약 522만 개 무단 발행 | 공개됨 | [www.businesspost.co.kr](https://www.businesspost.co.kr/BP?command=article_view&num=443602) |
| 2026-07-24 | 한화비전 카메라 프로그램에 개발용 접속 토큰이 들어간 채 배포됨 | 공개됨 | [it.chosun.com](https://it.chosun.com/news/articleView.html?idxno=2023092166735) |
| 2026-07-20 | 국립외교원 온라인교육시스템, 아홉 달 동안 침입을 모름 | 공개됨 | [www.yna.co.kr](https://www.yna.co.kr/view/AKR20260720084000504) |
| 2026-07-20 | 홈페이지 제작업체가 계약이 끝난 뒤에도 옛 사이트와 회원정보를 지우지 않아 검색에 노출 | 공개됨 | [www.pipc.go.kr](https://www.pipc.go.kr/np/default/agenda.do?op=view&mCode=E030010000&idxId=2026-0525) |
| 2026-04-17 | 법원행정처, 이름을 가린 판결서 PDF가 변환 오류로 덜 가려진 채 나간 사고 | 공개됨 | [www.scourt.go.kr](https://www.scourt.go.kr/portal/news/NewsViewAction.work?gubun=3&seqnum=2788) |
| 2026-01-05 | 작은 쇼핑몰·병원·대학 누리집 17곳 연쇄 해킹과 자료 판매 | 공개됨 | [zdnet.co.kr](https://zdnet.co.kr/view/?no=20260105134654) |

## 8. 고치는 방법

1. [KOREA_INCIDENTS_2025_2026.json](KOREA_INCIDENTS_2025_2026.json)만 고칩니다. 이 문서와 사고 목록은 자동으로 만들어집니다.
2. `node tools/incident_map.js --write`를 실행합니다. 출처가 없거나 대비책 파일이 사라졌으면 오류로 알려 줍니다.
3. 규칙은 [AGENTS.md](../AGENTS.md)에 있습니다.

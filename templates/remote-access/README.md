# 원격접속을 안전하게 여는 방법

작은 회사가 서버, 사무실 PC, VPN 장비에 밖에서 접속할 때 쓰는 안내입니다. 보안 담당자가 없어도 순서대로 따라 할 수 있게 썼습니다.

시간이 없으면 세 가지부터 하세요. 관리용 포트(서버를 관리하러 들어가는 문)를 인터넷에서 닫습니다(1장). 닫기 전에 VPN이나 서버 회사의 콘솔로 들어갈 수 있는지 먼저 해 봅니다. VPN의 모든 계정에 2단계 인증을 켭니다(3장). 늘 열려 있는 업체의 원격접속을 끊습니다(4장).

1장과 2장은 전산 담당자나 업체가 합니다. 맡길 사람에게 이 문서를 주고, 끝나면 시험한 결과를 보여 달라고 하세요. 대표는 3장의 점검표와 4장의 신청서를 씁니다.

| 말 | 뜻 |
|---|---|
| 포트 | 컴퓨터에 들어가는 번호가 붙은 문 |
| VPN | 밖에서 회사 네트워크로 들어오는 전용 통로 |
| SSH | 리눅스 서버를 멀리서 관리하는 접속 방법 |
| 키 | 비밀번호 대신 쓰는 파일. 공개 키는 서버에 두고 개인 키는 내 PC에만 둡니다 |
| root | 서버에서 무엇이든 할 수 있는 최고 관리자 계정 |

리눅스 서버에 넣는 SSH 설정 파일은 [sshd-hardened.conf](sshd-hardened.conf)입니다. 반드시 2장의 순서대로 넣으세요. 순서를 건너뛰면 서버에 못 들어갈 수 있습니다.

## 이런 사고 때문에 만들었습니다

| 있었던 일 | 문제 번호 | 막는 곳 |
|---|---|---|
| VPN 장비를 공장 출고 비밀번호 그대로 썼고 2단계 인증이 없었습니다 | P24 기기의 기본 비밀번호, P05 원격접속과 VPN | 3장 |
| 제조사가 위험하다고 알렸는데도 VPN 장비를 업데이트하지 않았습니다 | P13 업데이트하지 않은 서버와 잊힌 서버, P05 | 3장 |
| 유지보수 업체가 늘 열어 둔 원격 프로그램을 타고 고객사에 랜섬웨어가 퍼졌습니다 | P11 위탁업체와 유지보수 업체, P16 랜섬웨어와 백업 | 4장 |
| 훔친 VPN 계정으로 직원처럼 들어왔습니다 | P03 다른 곳에서 유출된 비밀번호로 로그인 시도, P05 | 1장, 3장 |

---

## 1. 무엇을 열고 무엇을 닫을까요

위에서부터 고릅니다.

1. **관리용 포트를 인터넷에 하나도 열지 않습니다.** 홈페이지가 쓰는 80과 443만 남깁니다. 메일 서버처럼 손님이나 다른 회사가 접속하는 것이 더 있으면 그 포트도 남깁니다. 직원과 업체는 VPN이나 ZTNA(허락된 사람을 프로그램 하나에만 들여보내는 접속 서비스)로 먼저 들어옵니다. 모두 2단계 인증을 씁니다. 비밀번호에 더해 인증 앱이나 보안키로 한 번 더 확인하는 것입니다. VPN 장비는 밖에서 보이므로 3장을 꼭 지킵니다.
2. **꼭 열어야 하면 SSH만 엽니다.** 키로만 로그인하게 하고(2장), 방화벽이나 클라우드 보안 그룹에서 정한 주소만 허용합니다. 예: 22번 포트의 허용 주소를 `0.0.0.0/0`(모든 곳)에서 사무실 주소 `203.0.113.10/32`로 바꾸고, IPv6의 `::/0` 줄은 지웁니다. 지금 접속한 내 주소가 허용 목록에 있는지 먼저 확인하세요. 없으면 나도 못 들어갑니다.
3. **아래 세 가지는 인터넷에 열지 않습니다.** 1번으로 들어온 사람만 쓰게 합니다.
   - 원격 데스크톱: RDP(3389), VNC(5900)
   - DB: MySQL(3306), PostgreSQL(5432), MSSQL(1433), Oracle(1521), Redis(6379), MongoDB(27017)
   - 관리자 페이지: 홈페이지 관리자, VPN 장비, 공유기, NAS, CCTV

자주 놓치는 것도 확인하세요.

- 포트 번호만 바꾸면 막은 것이 아닙니다. 자동 검색 프로그램은 바꾼 번호도 찾아냅니다.
- 공유기의 포트포워딩과 DMZ 설정에 예전에 열어 둔 것이 남아 있을 수 있습니다.
- PC 원격 제어 프로그램도 열린 문입니다. 무인 접속을 끄고, 꼭 필요하면 2단계 인증과 접속 알림을 켜세요.
- Docker로 연 포트는 `ufw`로 막아도 열려 있습니다. `127.0.0.1:5432:5432`처럼 서버 안쪽에만 여세요.
- 사무실 인터넷 주소가 바뀌는 상품이면 허용 목록이 맞지 않게 됩니다. 고정 IP를 쓰거나 1번을 고르세요.

지금 열린 포트를 안과 밖에서 확인합니다. 우리 회사 주소만 확인하세요.

```bash
# 리눅스 서버 안에서. 주소가 0.0.0.0, [::], *이면 모든 곳에서 받을 준비가 된 포트입니다
sudo ss -tulpn
```

```powershell
# 휴대전화 인터넷에 연결한 윈도우 PC에서. TcpTestSucceeded가 True면 밖에서 열려 있습니다
Test-NetConnection 203.0.113.10 -Port 3389
```

---

## 2. SSH 설정 파일 넣기

대상은 OpenSSH 8.9 이상(Ubuntu 22.04, Debian 12와 그 이후)과 RHEL 9 계열 이후(8.7 이상)입니다. 서버에서 `ssh -V`로 확인합니다.

**시작하기 전에**

- SSH 없이 들어갈 길로 **실제로 한 번 로그인해 봅니다.** 클라우드의 시리얼 콘솔이나 서버에 연결한 모니터가 그 길입니다. 브라우저에서 여는 SSH 창은 SSH가 막히면 함께 막힙니다.
- SSH 창을 두 개 열고 끝날 때까지 닫지 않습니다. 설정을 다시 읽어도 이미 열린 창은 끊기지 않습니다.
- SSH에 이미 일회용 번호(OTP)를 쓰고 있다면 설정 파일의 `AuthenticationMethods` 아래 설명을 먼저 읽습니다.
- root로만 쓰던 서버라면 자기 계정부터 만듭니다.

```bash
useradd -m -s /bin/bash kim
passwd kim
usermod -aG sudo kim                  # RHEL 계열은 sudo 대신 wheel
```

**1) 키를 만들고, 키만으로 접속되는지 봅니다.** 내 PC에서 합니다. 윈도우는 Git Bash에서 실행합니다.

```bash
ssh-keygen -t ed25519                 # 키 파일의 암호(passphrase)를 꼭 정하세요
ssh-copy-id kim@app.example.com
ssh -o PreferredAuthentications=publickey kim@app.example.com
```

- `Overwrite (y/n)?`라고 물으면 이미 키가 있는 것입니다. `n`을 누르고 그 키를 씁니다. 덮어쓰면 그 키로 들어가던 서버에 못 들어갑니다.
- 접속한 창에서 `sudo whoami`를 쳐 봅니다. `root`가 나오지 않으면 멈추세요. root 로그인을 막은 뒤에는 서버를 관리할 수 없습니다.
- USB 보안키가 있으면 `ssh-keygen -t ed25519-sk`로 만드세요. 키 파일을 훔쳐도 보안키가 없으면 쓸 수 없습니다.

**2) 그룹을 만들고 접속할 계정을 모두 넣습니다.** 서버에서 합니다.

```bash
sudo groupadd ssh-users
sudo usermod -aG ssh-users kim        # 계정마다 반복합니다. 배포와 백업에 쓰는 계정도 넣습니다
getent group ssh-users                # 여기 없는 계정은 반영한 뒤 들어올 수 없습니다

# 최근에 들어온 계정과 방법을 세어 봅니다. 위 그룹에 빠진 계정이 없어야 합니다
sudo journalctl -u ssh -u sshd --since '30 days ago' | grep -oE 'Accepted \S+ for \S+' | sort | uniq -c
```

`password`나 `keyboard-interactive`로 나온 계정은 키 없이 들어오고 있을 수 있습니다. 그 사람도 1)을 마친 뒤에 다음으로 갑니다. `root`가 보이면 백업이나 배포 프로그램이 root로 들어오는지 확인하고, 다른 계정으로 먼저 바꿉니다. 그러지 않으면 반영한 뒤 백업이 조용히 멈춥니다. 방금 들어온 내 계정도 나오지 않으면 기록이 다른 곳에 있는 것입니다. `/var/log/auth.log`나 `/var/log/secure`를 봅니다.

**3) 파일을 넣고 문법을 검사합니다.**

```bash
# 내 PC에서
scp sshd-hardened.conf kim@app.example.com:

# 서버에서
sudo grep -rniE '^\s*(Include|Match)\b' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/
sudo ls /etc/ssh/sshd_config.d/              # 00-hardened.conf보다 앞서는 이름이 없어야 합니다
sudo install -m 600 sshd-hardened.conf /etc/ssh/sshd_config.d/00-hardened.conf
sudo sshd -t                                 # 아무 말이 없으면 통과입니다
```

- `Include /etc/ssh/sshd_config.d/*.conf` 줄은 `/etc/ssh/sshd_config`의 다른 설정보다 위에 있어야 합니다. 없으면 맨 위에 넣습니다.
- `Match` 줄이 보이면 적어 두고 4)에서 한 번 더 확인합니다.
- `sshd -t`가 오류를 내면 다음으로 가지 마세요. 바로 고칠 수 없으면 아래 **되돌리기**로 파일을 빼 둡니다. 틀린 파일이 남아 있으면 서버를 다시 켰을 때 SSH가 켜지지 않습니다.

**4) 실제로 쓰일 값을 봅니다.** 문법이 맞아도 다른 파일의 값이 이겼을 수 있습니다.

```bash
sudo sshd -T | grep -E '^(permitrootlogin|pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|authenticationmethods|allowgroups|allowusers|allowtcpforwarding|loglevel) '
```

아래와 같아야 합니다. 순서는 다를 수 있습니다.

```text
permitrootlogin no
pubkeyauthentication yes
passwordauthentication no
kbdinteractiveauthentication no
allowtcpforwarding no
loglevel VERBOSE
allowgroups ssh-users
authenticationmethods publickey
```

값이 다르거나 `allowgroups`, `allowusers` 줄이 더 보이면 다른 파일의 설정이 섞인 것입니다. 고치기 전에는 반영하지 마세요. OTP를 쓰는 서버는 `kbdinteractiveauthentication yes`와 `authenticationmethods publickey,keyboard-interactive`가 나와야 맞습니다.

3)에서 `Match`가 보였다면 이 결과만으로는 모자랍니다. `Match` 안의 값은 이 파일보다 우선하는데 위에는 나오지 않습니다. `Match`에 적힌 사람과 주소를 넣어 다시 보고, 값이 다르면 그 `Match`를 고칩니다.

```bash
sudo sshd -T -C user=kim,host=pc.example.com,addr=203.0.113.10 | grep -E '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|authenticationmethods|allowgroups) '
```

**5) 반영하고 새 창에서 시험합니다.**

```bash
sudo systemctl reload ssh             # Ubuntu, Debian
sudo systemctl reload sshd            # RHEL 계열
```

```bash
# 새 창에서. 열어 둔 창 두 개는 그대로 둡니다
ssh kim@app.example.com                              # 접속되어야 합니다
ssh -o PubkeyAuthentication=no kim@app.example.com   # Permission denied (publickey)가 나와야 합니다
ssh root@app.example.com                             # 거절되어야 합니다
```

세 가지가 모두 맞을 때만 열어 둔 창을 닫습니다. 다음 날 자동 백업과 배포가 성공했는지도 봅니다. 나중에 설정을 고칠 때도 `sudo sshd -t`부터 다시 합니다.

**되돌리기.** 열어 둔 창이나 웹 콘솔에서 합니다.

```bash
sudo mv /etc/ssh/sshd_config.d/00-hardened.conf ~/
sudo sshd -t && sudo systemctl reload ssh            # RHEL 계열은 sshd
```

**누가 어느 키로 들어왔는지 보기.** 로그의 지문과 등록된 키의 지문을 맞춰 봅니다.

```bash
sudo journalctl -u ssh -u sshd --since today | grep 'Accepted publickey'
sudo ssh-keygen -lf /home/kim/.ssh/authorized_keys
```

| 이런 말이 나오면 | 이유와 해결 |
|---|---|
| `Permission denied (publickey)` | 계정이 `ssh-users` 그룹에 없거나, 키가 등록되지 않았거나, 다른 사람도 홈 폴더를 고칠 수 있게 되어 있습니다. 이유는 서버 로그에 나옵니다: `sudo journalctl -u ssh -u sshd -n 30` |
| `Too many authentication failures` | PC에 키가 여러 개라서 맞는 키를 내밀기 전에 횟수가 끝났습니다. `ssh -o IdentitiesOnly=yes -i ~/.ssh/id_ed25519 kim@app.example.com`으로 접속합니다 |
| `administratively prohibited` | DB 터널이나 편집기의 원격 기능이 TCP 전달을 쓰려다 막힌 것입니다. 필요한 사람만 설정 파일 맨 아래의 `Match` 예시로 허용합니다. 편집기를 쓰려면 `PermitOpen` 줄을 `PermitOpen 127.0.0.1:* localhost:*`로 바꿉니다. 그 사람은 이 서버 안쪽의 모든 포트에 닿을 수 있게 됩니다 |

DB 터널은 `ssh -N -L 15432:127.0.0.1:5432 kim@app.example.com`으로 열고, DB 프로그램에서 `127.0.0.1`의 `15432` 포트로 접속합니다. `PermitOpen`은 적힌 글자 그대로 비교하므로 `localhost`라고 쓰면 거절됩니다.

---

## 3. VPN과 방화벽 장비

이 장비가 뚫리면 회사 안쪽이 모두 열립니다. 장비마다 확인하세요.

**처음 한 번**

- [ ] 공장 출고 비밀번호를 모두 바꿨습니다. 관리자 계정뿐 아니라 시험용, 유지보수용 계정도 바꿨습니다.
- [ ] 쓰지 않는 계정을 지웠습니다.
- [ ] 모든 사람이 2단계 인증을 씁니다. 대표, 장비 관리자, 유지보수 업체도 예외가 없습니다. 문자 인증보다 인증 앱이나 보안키가 낫습니다. 휴대전화를 잃어버렸을 때 들어갈 방법(복구 코드, 두 번째 관리자)도 정했습니다.
- [ ] 로그인을 여러 번 틀리면 잠깁니다. 예: 5번 틀리면 10분 동안 막고 담당자에게 알립니다.
- [ ] 장비의 관리자 화면이 인터넷에서 열리지 않습니다. 사무실 안의 정한 PC에서만 열립니다.
- [ ] VPN으로 들어온 사람은 자기 일에 필요한 서버에만 닿습니다.
- [ ] 접속 기록을 장비 밖에도 보관합니다. 장비 안의 기록은 용량이 차면 지워집니다.

**계속**

- [ ] 제조사의 보안 공지 메일을 받는 담당자가 있습니다. 담당자: [이름]. [KISA 보호나라](https://www.boho.or.kr)의 보안공지도 봅니다.
- [ ] 제조사가 위험하다고 알리면 **며칠 안에** 업데이트합니다. 업데이트하기 전에 장비의 설정을 파일로 저장합니다. 이미 공격에 쓰인다는 공지면 그날 합니다. 그날 못 하면 업데이트할 때까지 그 기능을 끕니다.
- [ ] 분기마다 계정 목록을 보고 퇴사자 계정을 지웁니다. 모르는 계정은 막고 누가 언제 만들었는지 확인합니다. 침입 흔적일 수 있으므로 바로 지우지 않습니다.

이용자(온라인 서비스를 쓰는 고객)의 개인정보를 다루는 시스템에 직원이나 업체가 밖에서 접속할 때는 일회용 번호나 인증서 같은 안전한 인증수단을 반드시 써야 합니다. 권장이 아니라 의무입니다([안전성 확보조치 기준](https://www.law.go.kr/%ED%96%89%EC%A0%95%EA%B7%9C%EC%B9%99/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EC%9D%98%EC%95%88%EC%A0%84%EC%84%B1%ED%99%95%EB%B3%B4%EC%A1%B0%EC%B9%98%EA%B8%B0%EC%A4%80) 제6조 제2항).

**업데이트만으로 끝나지 않을 때가 있습니다.** 이미 공격에 쓰인 구멍이었다면, 업데이트하기 전에 들어온 사람이 남아 있을 수 있습니다. 먼저 장비의 접속 기록을 내려받고 모르는 계정을 사진으로 남깁니다. 다시 켜거나 업데이트하면 기록이 지워질 수 있습니다. 그다음 열린 접속을 모두 끊고 비밀번호와 인증서를 바꿉니다. 흔적이 보이면 장비를 초기화하지 말고 [사고 초안의 2장](../sme-ops/INCIDENT_NOTICE.md#2-첫-1시간)을 따릅니다.

**제조사가 더는 업데이트를 주지 않을 때**

1. 제조사 홈페이지에서 모델 이름으로 지원 종료일(EOL)을 찾습니다.
2. 이미 지났으면 교체합니다. 새 구멍이 나와도 고칠 방법이 없습니다.
3. 교체할 때까지 VPN 기능과 인터넷 쪽 관리자 화면을 끕니다. 끌 수 없으면 정한 주소만 허용하고 교체 날짜를 적어 둡니다.
4. 새 장비가 잘 되는지 본 뒤, 버리거나 팔기 전에 옛 장비를 초기화합니다. 설정 안에 비밀번호와 인증서가 남아 있습니다.

---

## 4. 유지보수 업체의 접속

업체 한 곳이 뚫리면 그 업체가 접속할 수 있는 고객사가 모두 위험합니다. 그래서 평소에는 닫아 두고, 일할 때만 엽니다.

- [ ] **요청할 때만 엽니다.** 시간을 정해 열고, 끝나면 닫습니다.
- [ ] **늘 켜져 있는 원격 프로그램을 지웁니다.** 서버와 PC에 설치된 프로그램을 보고, 무인 접속이 켜진 것이 있는지 업체에 물어봅니다.
- [ ] **사람마다 계정을 따로 줍니다.** 업체 공용 계정으로는 누가 했는지 알 수 없습니다.
- [ ] **업체도 2단계 인증을 씁니다.**
- [ ] **기록을 남깁니다.** 접속한 시각과 한 일을 적고, 가능하면 화면을 녹화합니다. 기록은 업체가 지울 수 없는 곳에 둡니다.
- [ ] **백업을 지울 권한을 주지 않습니다.** 업체 계정이 뚫려도 백업은 남아야 합니다.
- [ ] **다시 전화해 확인합니다.** 메일, 문자, 메신저로 원격접속을 요청받으면 거기 적힌 번호가 아니라 계약서에 있는 번호로 전화합니다.

이 내용을 계약서에 넣는 초안은 [VENDOR_CLAUSES.md](../sme-ops/VENDOR_CLAUSES.md)에 있습니다.

**원격접속 신청서** (접속할 때마다 한 장)

| 항목 | 내용 |
|---|---|
| 누가 (업체, 이름, 전화번호) | |
| 왜 (할 일) | |
| 어디에 (서버나 장비) | |
| 언제부터 언제까지 | |
| 계약서의 번호로 확인 전화를 한 시각 | |
| 승인한 사람과 시각 | |
| 닫은 시각과 닫은 사람 | |
| 기록을 둔 곳 | |

닫은 시각이 비어 있는 신청서는 아직 열려 있는 접속입니다. 퇴근하기 전에 확인하세요.

**SSH로 열어 줄 때의 예시(전산 담당자용).** 2장을 마친 서버에서 합니다. 업체가 보낸 공개 키 앞에 접속할 주소와 끝나는 시각을 붙여 `lee.pub` 파일에 한 줄로 적습니다. 아래 예시는 2027년 1월 5일 18시까지입니다. 시각은 서버의 시간대로 셉니다. 클라우드 서버는 한국 시간이 아닐 수 있으니 `date`로 먼저 확인하세요.

```text
from="198.51.100.7",expiry-time="202701051800" ssh-ed25519 (업체가 보낸 공개 키) lee
```

```bash
# 열기. 1월 6일이 되면(한국 시간 오전 9시) 계정도 저절로 막힙니다
sudo useradd -m -s /bin/bash -G ssh-users vendor-lee
sudo chage -E 2027-01-06 vendor-lee
sudo install -d -m 700 -o vendor-lee -g vendor-lee /home/vendor-lee/.ssh
sudo install -m 600 -o vendor-lee -g vendor-lee lee.pub /home/vendor-lee/.ssh/authorized_keys

# 닫기. 계정 만료일을 지난 날로 바꾸고(1은 1970년 1월 2일) 열린 접속을 끊습니다
sudo chage -E 1 vendor-lee
sudo pkill -KILL -u vendor-lee
```

- 다음에 다시 열 때는 `useradd`만 빼고 새 날짜로 같은 순서를 반복합니다.
- 업체를 위해 방화벽이나 VPN에서 연 것도 함께 닫습니다.
- 업체는 자기 계정의 `authorized_keys`를 고칠 수 있습니다. 키에 적은 주소와 시각만 믿지 말고 만료일과 닫기를 꼭 함께 씁니다.
- 업체 계정에 `sudo` 전체 권한을 주면 업체가 스스로 다시 열 수 있습니다. 필요한 명령만 허용하고, 닫은 뒤 계정과 키 목록을 확인하세요.
- 업체에는 USB 보안키로 만든 키를 요구하는 것이 좋습니다. 공개 키가 `sk-`로 시작합니다. 키 파일만 훔쳐서는 쓸 수 없습니다.

---

## 5. 이것으로 막지 못하는 것

- **접속할 수 있는 사람의 PC가 감염된 경우(P08).** 공격자는 그 사람의 VPN과 SSH를 그대로 씁니다. 2단계 인증도 이미 열린 접속은 막지 못합니다.
- **권한이 있는 사람이 나쁜 마음을 먹은 경우(P10).** 기록은 남지만 막지는 못합니다.
- **아직 알려지지 않은 VPN 장비의 구멍.** 업데이트가 나오기 전에는 고칠 수 없습니다. 들어온 사람이 닿는 곳을 미리 줄여 두는 것이 중요합니다.
- **홈페이지와 앱의 구멍(P01, P02).** 이 문서와 다른 길로 들어옵니다.
- **이미 들어와 있는 공격자(P15).** 설정을 바꿔도 나가지 않습니다. 의심되면 [사고 초안](../sme-ops/INCIDENT_NOTICE.md)을 따릅니다.
- **랜섬웨어 뒤의 복구(P16).** 지울 수 없는 백업이 따로 있어야 합니다.
- **TCP 전달을 꺼도 길이 완전히 막히지는 않습니다.** 서버에서 명령을 실행할 수 있는 사람은 자기 프로그램으로 길을 낼 수 있습니다.

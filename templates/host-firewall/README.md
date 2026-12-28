# Docker 호스트용 L3/L4 포트스캔 함정 (UFW + Fail2Ban + nftables Dual Chain)

일반적인 Fail2Ban 설정은 `input` 체인만 차단하기 때문에 **Docker가 `FORWARD` 체인으로 직접 포워딩하는 컨테이너 공개 포트(`80`/`443`)는 차단하지 못하는 사각지대**가 존재합니다. 이 템플릿은 미사용 미끼 포트(`3000/tcp`, `8000/tcp`)를 통해 포트 스캐너를 선제 식별하고 `nftables`의 `input` + `forward` 이중 체인에서 동시에 `drop` 차단합니다. IPv4·IPv6를 모두 차단하며, HTTP/3(`443/udp`)까지 막기 위해 TCP뿐 아니라 모든 프로토콜을 차단합니다.

## 1. UFW 미끼 포트 차단 + 커널 로깅 설정
먼저 외부 인터페이스 이름을 확인하세요. `eth0`이 아니면(예: `ens3`, `enp1s0`) 아래 명령과 필터 파일의 `IN=eth0`을 모두 바꿔야 합니다. 이름이 틀리면 오류 없이 아무것도 탐지되지 않습니다.
```bash
ip route show default

# 실제 서비스가 리스닝하지 않는 외부 eth0 미끼 포트 차단 및 커널 로그 기록
sudo ufw deny in on eth0 log to any port 3000 proto tcp
sudo ufw deny in on eth0 log to any port 8000 proto tcp
sudo ufw status numbered
```

## 2. Fail2Ban 필터 · 액션 · 재일 설치
```bash
sudo cp fail2ban-portscan-trap-filter.conf /etc/fail2ban/filter.d/saas-portscan-trap.conf
sudo cp fail2ban-nft-dualchain-action.conf /etc/fail2ban/action.d/saas-nft-dualchain.conf
sudo cp fail2ban-portscan-trap-jail.conf   /etc/fail2ban/jail.d/saas-portscan-trap.conf
sudo fail2ban-client reload
```

> **이 템플릿의 이전 버전을 이미 쓰고 있다면** `reload`만 하지 마세요. nftables 집합 이름이 바뀌어서, 그 순간 차단돼 있던 IP가 옛 집합에 남아 **영구히** 차단되고 `unbanip`으로도 풀리지 않습니다. 파일을 복사하기 전에 Fail2Ban을 멈추고 테이블을 지운 뒤, 마지막 `reload` 대신 다시 시작합니다. (테이블은 다음 차단 때 새로 만들어집니다.)
> ```bash
> sudo systemctl stop fail2ban
> sudo nft delete table inet f2b-table
> # 위의 cp 명령 3개를 실행한 뒤
> sudo systemctl start fail2ban
> ```

## 3. 운영 검증 명령어
```bash
# 재일 상태 및 실시간 차단 IP 확인
sudo fail2ban-client status saas-portscan-trap

# nftables input + forward 이중 체인 적용 확인 (첫 차단이 발생한 뒤 생성됨)
sudo nft list table inet f2b-table
```

> **주의**: 클라우드 CDN(Cloudflare 등) 공식 IPv4/IPv6 CIDR과 관리용 VPN/사설망 대역은 반드시 `ignoreip`에 최신화해 두어야 정상 프록시 트래픽의 오차단을 방지할 수 있습니다.

> **한계(출발지 IP 위조)**: 이 함정은 응답이 필요 없는 SYN 패킷 2개만으로 동작하므로, 공격자가 고객사·제휴 API·모니터링 서비스의 IP로 위조한 패킷을 보내 해당 IP를 차단시킬 수 있습니다. 차단되면 안 되는 IP는 모두 `ignoreip`에 넣고, 목록을 완전하게 관리하기 어렵다면 `bantime`을 짧게 하고 `bantime.increment`를 끄세요.

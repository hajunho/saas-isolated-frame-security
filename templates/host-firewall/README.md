# Docker 호스트용 L3/L4 포트스캔 함정 (UFW + Fail2Ban + nftables Dual Chain)

일반적인 Fail2Ban 설정은 `input` 체인만 차단하기 때문에 **Docker가 `FORWARD` 체인으로 직접 포워딩하는 컨테이너 공개 포트(`80`/`443`)는 차단하지 못하는 사각지대**가 존재합니다. 이 템플릿은 미사용 미끼 포트(`3000/tcp`, `8000/tcp`)를 통해 포트 스캐너를 선제 식별하고 `nftables`의 `input` + `forward` 이중 체인에서 동시에 `drop` 차단합니다.

## 1. UFW 미끼 포트 차단 + 커널 로깅 설정
```bash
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

## 3. 운영 검증 명령어
```bash
# 재일 상태 및 실시간 차단 IP 확인
sudo fail2ban-client status saas-portscan-trap

# nftables input + forward 이중 체인 적용 확인
sudo nft list table inet f2b-table
```

> **주의**: 클라우드 CDN(Cloudflare 등) 공식 IPv4/IPv6 CIDR과 관리용 VPN/사설망 대역은 반드시 `ignoreip`에 최신화해 두어야 정상 프록시 트래픽의 오차단을 방지할 수 있습니다.

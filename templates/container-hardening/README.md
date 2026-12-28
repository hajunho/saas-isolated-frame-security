# CIS Docker Benchmark v1.8.0 Container Hardening Templates (SaaS / FastAPI)

벤더 중립적(Vendor-Neutral) **CIS Docker Benchmark v1.8.0** 기준 프로덕션 컨테이너 하드닝 템플릿입니다.
컨테이너 탈출(Container Escape), 런타임 악성코드 드롭(Rootfs 변조), `/tmp` 바이너리 실행, Fork Bomb(PID 고갈), 그리고 과다 리눅스 Capability 남용을 원천 차단합니다.

## 핵심 적용 통제 (CIS Docker Benchmark v1.8.0)
- **CIS 4.1 (`USER appuser`)**: 멀티스테이지 빌드 + 비루트 시스템 유저 실행 (`Dockerfile.hardened`)
- **CIS 5.4 (`cap_drop: [ALL]`)**: 모든 리눅스 커널 Capability 제거
- **CIS 5.5 (`privileged: false`)**: 특권 컨테이너 금지
- **CIS 5.11 (`mem_limit: 1024m`)**: 메모리 상한으로 호스트 메모리 고갈 차단
- **CIS 5.13 (`read_only: true`)**: 읽기 전용 루트 파일시스템 강제 + `/tmp` 전용 `tmpfs` (`noexec,nosuid,nodev,size=64m`)
- **CIS 5.26 (`no-new-privileges:true`)**: `setuid`/`setgid` 권한 상승 차단
- **CIS 5.29 (`pids_limit: 256`)**: 프로세스 수 상한으로 Fork Bomb DoS 차단
- **실제 클라이언트 IP 보존(`FORWARDED_ALLOW_IPS`)**: 리버스 프록시 컨테이너가 보낸 `X-Forwarded-For`만 신뢰합니다. 설정하지 않으면 모든 사용자가 프록시 IP 하나로 보여, 스캐너 한 대를 차단할 때 전체 사용자가 차단됩니다. `edge_internal` 서브넷(`172.30.0.0/24`)이 기존 네트워크와 겹치면 두 값을 함께 바꾸세요.
- **CI/CD 자동 검증**: 배포 후 `docker inspect <container>` 출력을 [security_gateway.py](../../reference/backend-python-fastapi/security_gateway.py)의 `audit_container_cis_inspect()`로 자동 검증해 회귀를 차단하세요. 위 항목 외에 호스트 네트워크(5.10)·PID(5.16)·IPC(5.17) 네임스페이스 공유, seccomp 해제(5.22), `docker.sock` 마운트(5.32)도 함께 검사합니다.

```bash
docker inspect app_service | python -c "
import json, sys
sys.path.insert(0, 'reference/backend-python-fastapi')
from security_gateway import audit_container_cis_inspect
data = json.load(sys.stdin)[0]
findings = audit_container_cis_inspect(data, require_non_root=True)
assert not findings, findings
print('CIS Docker Benchmark PASS')
"
```

# CIS Docker Benchmark v1.7 Container Hardening Templates (SaaS / FastAPI)

벤더 중립적(Vendor-Neutral) **CIS Docker Benchmark v1.7** 기준 프로덕션 컨테이너 하드닝 템플릿입니다.
컨테이너 탈출(Container Escape), 런타임 악성코드 드롭(Rootfs 변조), `/tmp` 바이너리 실행, Fork Bomb(PID 고갈), 그리고 과다 리눅스 Capability 남용을 원천 차단합니다.

## 핵심 적용 통제 (CIS Docker Benchmark v1.7)
- **CIS 4.1 (`USER appuser`)**: 멀티스테이지 빌드 + 비루트 시스템 유저 실행 (`Dockerfile.hardened`)
- **CIS 5.3 (`cap_drop: [ALL]`)**: 모든 리눅스 커널 Capability 제거
- **CIS 5.4 (`privileged: false`)**: 특권 컨테이너 금지
- **CIS 5.12 (`read_only: true`)**: 읽기 전용 루트 파일시스템 강제 + `/tmp` 전용 `tmpfs` (`noexec,nosuid,nodev,size=64m`)
- **CIS 5.25 (`no-new-privileges:true`)**: `setuid`/`setgid` 권한 상승 차단
- **CIS 5.28 (`pids_limit: 256`)**: 프로세스 수 상한으로 Fork Bomb DoS 차단
- **CI/CD 자동 검증**: 배포 후 `docker inspect <container>` 출력을 [security_gateway.py](../../reference/backend-python-fastapi/security_gateway.py)의 `audit_container_cis_inspect()`로 자동 검증해 회귀를 차단하세요.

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

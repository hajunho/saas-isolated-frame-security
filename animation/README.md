# Secure 3D Stage-Break Overlay Animation (`animation/`)

데스크톱 앱에서 단순한 2D 투명 펫 팝업을 넘어, **신세계백화점 미디어파사드형 아나모픽(Anamorphic) 3D 돌출 연출**과 **메뉴 조각별 3D 조립 애니메이션**을 구현하면서도, 투명 오버레이와 화면 복제 코드가 일으키기 쉬운 보안 사고(클릭재킹, 타 창 화면 스크래핑, 비밀 정보 잔존, 숨김 창 좀비화, DLL 하이재킹, GPU 메모리 고갈)를 설계 단계와 CI에서 지속적으로 차단하는 오픈소스 레퍼런스 모듈입니다.

> 왜 UI 애니메이션 코드를 보안 저장소에 공개하나요?
> "쓸데없는 UI 코드는 늘 보안 사고를 일으킨다." 화려한 투명 오버레이, 화면 캡처, Win32 P/Invoke가 들어가는 순간 클릭 가로채기, 비밀번호 노출, 프로세스 외 화면 캡처, 원격 에셋 로드 같은 취약점이 반복해서 생깁니다. 이 폴더는 처음부터 공개 저장소에 두고 자동 보안 점검(CI + 주간 정기 감사)과 커뮤니티 리뷰를 지속적으로 받기 위해 분리했습니다.

## 폴더 구성

| 파일 또는 폴더 | 역할 |
|---|---|
| [01_DIRECTION_PLAN.md](01_DIRECTION_PLAN.md) | 연출 기획서 (아나모픽 3D 착시 원리, 6단계 타임라인, 스프링 물리, 프레임 돌파 및 메뉴 조립, 중단과 저모션 UX) |
| [02_TECHNICAL_AND_SECURITY_DESIGN.md](02_TECHNICAL_AND_SECURITY_DESIGN.md) | 기술 기획 및 보안 위협 모델 (WinUI 3 / DirectComposition 아키텍처, 인프로세스 복제와 민감영역 마스킹, 15가지 위협과 강제 불변식) |
| [src/SecureStageAnimation.Core/](src/SecureStageAnimation.Core/) | 크로스플랫폼 .NET 8/9 순수 핵심 엔진 (보안 정책 검증기, 민감 영역 레닥터, 3D 아나모픽 투영 및 스프링 플래너, Fail-Safe 상태 머신) |
| [src/SecureStageAnimation.WinUI3/](src/SecureStageAnimation.WinUI3/) | Windows 11 / WinUI 3 전용 어댑터 (허용 목록 기반 `System32` P/Invoke, 인프로세스 스냅샷 계약, 워치독 기반 투명 스테이지 코디네이터) |
| [tests/SecureStageAnimation.Tests/](tests/SecureStageAnimation.Tests/) | 외부 NuGet 의존성 0개 기반 단위 및 적대적(Adversarial) 보안 회귀 테스트 스위트 |
| [security/audit_animation_security.py](security/audit_animation_security.py) | 데스크톱 UI 애니메이션 전용 15종 정적 보안 감사 도구 (CLI + SARIF 2.1.0 출력 지원) |
| [security/test_audit_animation_security.py](security/test_audit_animation_security.py) | 보안 감사 도구의 탐지 정확도를 공격 픽스처로 검증하는 단위 테스트 |
| [security/animation-security.workflow.yml](security/animation-security.workflow.yml) | GitHub Actions 지속적 보안 점검 워크플로 정의 (`.github/workflows/animation-security.yml`로 활성화) |
| [demo/index.html](demo/index.html) | 네트워크 연결 0, 엄격한 CSP(`default-src 'none'`), `innerHTML`/`eval` 금지 상태로 동작하는 오프라인 3D 조립 연출 인터랙티브 미리보기 |

## 바로 실행해 보기

### 1. 핵심 3D 엔진 및 보안 불변식 테스트 (.NET 8 또는 .NET 9)

외부 패키지를 내려받지 않고 표준 라이브러리만으로 빌드와 테스트를 수행합니다.

```bash
dotnet build animation/src/SecureStageAnimation.Core/SecureStageAnimation.Core.csproj -c Release -p:TreatWarningsAsErrors=true
dotnet run --project animation/tests/SecureStageAnimation.Tests/SecureStageAnimation.Tests.csproj -c Release
```

### 2. UI 애니메이션 전용 정적 보안 감사 실행 (Python 3.11+)

```bash
python3 -W error -m unittest discover -s animation/security -v
python3 animation/security/audit_animation_security.py --target animation --strict
```

GitHub Code Scanning 연동용 SARIF 2.1.0 리포트를 만들려면 `--sarif` 옵션을 줍니다.

```bash
python3 animation/security/audit_animation_security.py --target animation --strict --sarif animation-security.sarif
```

### 3. 오프라인 3D 조립 연출 미리보기

`animation/demo/index.html`을 로컬 HTTP 서버로 열어 브라우저에서 바로 연출을 확인할 수 있습니다(CSP `script-src 'self'` 정책상 `file://` 대신 로컬 정적 서버 권장).

```bash
python3 -m http.server 8765 --bind 127.0.0.1 --directory animation/demo
```

브라우저에서 `http://127.0.0.1:8765/`를 열면 다음을 직접 조작할 수 있습니다.
- 조립 재생 (Replay Assembly) 및 분해 후 재조립 (Explode and Reassemble)
- 투명 스테이지 경계선과 아나모픽 프레임 오버플로우 시각화 (Stage Frame Debug)
- 민감 입력 영역(비밀번호, API 키) 사전 마스킹 시뮬레이션 (Sensitive Redaction)
- 저모션 모드(Reduced Motion) 및 `Esc` 즉시 중단과 원본 창 복구

## 지속적 보안 점검 (Continuous Security Check)

[security/animation-security.workflow.yml](security/animation-security.workflow.yml) 파일을 `.github/workflows/animation-security.yml`로 복사해 활성화하면 다음 시점에 자동으로 실행됩니다.
1. `animation/` 경로의 모든 Push 및 Pull Request
2. 매주 월요일 03:00 UTC 정기 감사 (`schedule`)
3. 수동 실행 (`workflow_dispatch`)

검사 항목은 4개 독립 잡으로 구성됩니다.
- Linux에서 .NET Core 엔진과 보안 불변식 테스트 (`/warnaserror` 포함)
- Windows 러너(`windows-latest`)에서 Win32/WinUI 3 어댑터 컴파일 검증
- Python 정적 보안 감사 도구 자체 단위 테스트 + `animation/` 전체 15종 보안 규칙 엄격 스캔 및 SARIF 산출
- 공급망 및 격리 점검 (Core 런타임 외부 패키지 0개, 데모/코드 내 외부 CDN URL 0개, `unsafe` 블록 0개, 시크릿 유출 0개)

## 검증 범위와 한계 (솔직한 기록)

이 저장소의 원칙에 따라 실제로 돌린 검증과 아직 Windows 실기기 확인이 필요한 항목을 명확히 구분합니다.

- **실제 실행 및 통과 완료**: `SecureStageAnimation.Core` 빌드 및 보안 불변식 테스트 스위트, `audit_animation_security.py` 15종 정적 규칙 및 공격 픽스처 단위 테스트, 오프라인 CSP 데모 검증.
- **Windows 11 실기기 확인 필요**: `SecureStageAnimation.WinUI3`의 실제 DWM(Desktop Window Manager) 프레임 타이밍, `WS_EX_LAYERED` 알파 전환 시 자식 WebView2 HWND와의 깜빡임 여부, 고주사율(120Hz 이상) 및 혼합 DPI 다중 모니터 환경에서의 1프레임 전환 정렬은 실제 Windows 11 PC에서 프로파일링이 필요합니다.

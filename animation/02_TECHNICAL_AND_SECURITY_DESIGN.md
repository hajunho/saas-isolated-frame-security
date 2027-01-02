# 02. 기술 기획서 및 보안 위협 모델 (Windows 11 / WinUI 3)

## 1. 핵심 설계 철학: UI 연출 코드의 제로 트러스트 격리

데스크톱 앱에서 "현재 창을 숨기고 더 큰 투명 창에 화면을 복제해 3D 애니메이션을 띄우는" 기능은 OS 저수준 권한(Win32 HWND 조작, 투명 합성, 비트맵 복제)에 닿습니다. 이런 코드는 한 줄만 느슨하게 짜도 심각한 보안 취약점이나 화면 먹통 사고로 이어집니다.

따라서 본 기술 기획은 **코어 로직과 OS 어댑터를 완전히 분리**하고, 아래 5가지 보안 공리를 코드와 CI에서 강제합니다.

1. **Zero Input Capture**: 오버레이 창은 영구적으로 클릭 통과(`WS_EX_TRANSPARENT`), 포커스 불가(`WS_EX_NOACTIVATE`), 작업표시줄 비표시(`WS_EX_TOOLWINDOW`) 상태를 유지합니다.
2. **Zero Cross-Process Scraping**: 바탕화면 전체 DC(`GetDC(NULL)`)나 타 프로세스 창 캡처를 코드와 CI 정적 검사에서 원천 금지합니다. 오직 자기 프로세스 내부 시각 트리만 복제합니다.
3. **Fail-Closed Redaction and Zero-Wipe**: 비밀번호, 토큰, 결제 정보 등 민감 영역이 측정되지 않거나 마스킹할 수 없으면 캡처 자체를 거부하고, 사용이 끝난 픽셀 버퍼는 즉시 0으로 덮어씁니다(`CryptographicOperations.ZeroMemory`).
4. **Guaranteed Owner Recovery**: 예외, 워치독 초과, 포커스 상실, 해상도 변경 등 어떤 경로로 종료되든 실제 앱 창 복구(`RestoreOwnerWindow`)가 멱등적으로 실행됩니다.
5. **Zero External Runtime Attack Surface**: 애니메이션 모듈 안에서 네트워크 요청, 파일 쓰기, 레지스트리 쓰기, 외부 프로세스 실행, 동적 XAML/스크립트 로딩, `unsafe` 포인터 연산을 모두 금지합니다.

---

## 2. 아키텍처 개요

```text
+-----------------------------------------------------------------------+
|  Host Desktop App (WinUI 3 / .NET 8+, Windows 11)                     |
|  - Owner Window (HWND_owner, never closed during animation)           |
|  - Semantic UI Slices + Sensitivity Tags (Password / Secret / PII)    |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|  SecureStageAnimation.Core (Pure Managed .NET, 0 NuGet dependencies)  |
|  1. StageSecurityPolicy      : bounds, pixel cap, WS_EX bitmask, PID  |
|  2. SensitiveRegionRedactor  : fail-closed redaction & zero-wipe      |
|  3. Anamorphic3DPlanner      : Matrix4x4 perspective, damped spring   |
|  4. OverlayLifecycleStateMachine : atomic hide/restore + watchdog     |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|  SecureStageAnimation.WinUI3 (Windows Adapter, System32 P/Invoke)     |
|  1. SafeWin32Interop         : allowlisted user32/dwmapi/kernel32     |
|  2. WinUI3VisualSnapshotProvider : in-process visual tree snapshot    |
|  3. AnamorphicStageCoordinator   : DirectComposition transparent host |
+-----------------------------------------------------------------------+
```

### 왜 Pure Core와 WinUI 3 어댑터를 분리했나?
- Win32와 DirectComposition은 Windows GUI 세션이 없으면 단위 테스트를 돌리기 어렵습니다.
- 반면 보안 사고의 대다수(오버플로우로 인한 GPU 메모리 고갈, 잘못된 `WS_EX` 플래그 조합, 타 PID 캡처 시도, 민감 영역 누락, 예외 시 숨김 창 미복구, `NaN` 행렬 크래시)는 **상태 머신과 정책 검증기 계층에서 결정론적으로 테스트**할 수 있습니다.
- Core를 외부 의존성 없는 순수 `.NET` 라이브러리로 분리하면 Linux, macOS, Windows 어디서나 1초 안에 수십 개의 적대적 보안 테스트를 자동 실행할 수 있습니다.

---

## 3. Windows 11 / WinUI 3 세부 기술 선택과 근거

### 3.1 투명 3D 스테이지 창 구현 방식 비교

| 방식 | 장점 | 한계와 주의점 | 채택 여부 |
|---|---|---|---|
| **A. 전용 DirectComposition + `Microsoft.UI.Composition` Win32 HWND (`WS_EX_NOREDIRECTIONBITMAP`)** | 픽셀 단위 알파 투명도가 검은 배경 없이 깔끔함. GDI 리다이렉션 버퍼를 할당하지 않아 VRAM 절약. `SpriteVisual` + `TransformMatrix`(4x4 원근 행렬) + `DropShadow` + `CompositionClip`을 120Hz GPU 컴포지터에서 직접 구동 | Win32 창 클래스 등록과 `DesktopWindowTarget` 연결 보일러플레이트 필요 | **권장 (기본 아키텍처)** |
| B. 일반 WinUI 3 XAML `Window` + `WS_EX_LAYERED` | XAML 마크업 친화적 | 기본 WinUI 3 XAML 데스크톱 아일랜드는 불투명 배경을 그리므로 투명 배경 처리 시 드라이버별 검은 배경 버그 위험이 높고, 추가 XAML 트리 오버헤드 발생 | 비권장 (보조 참고) |
| C. WebView2 투명 창 + HTML/CSS 3D | 웹 CSS로 만들기 쉬움 | Chromium 프로세스 추가 기동 지연(수백 ms), 메모리 수백 MB 점유, DOM/JS XSS 공격 표면 추가 | **금지 (보안 및 성능 부적합)** |

### 3.2 실제 앱 창 숨김과 복구 방식 (`DWMWA_CLOAK`을 피하는 이유)

- **주의**: `DwmSetWindowAttribute(..., DWMWA_CLOAK, ...)`은 Windows Shell/DWM 용도여서 일반 사용자 권한 프로세스나 AppContainer(패키지된 MSIX WinUI 3 앱)에서 호출하면 `E_ACCESSDENIED (0x80070005)`가 발생할 수 있습니다.
- **WinUI 3 라이프사이클 주의**: 마지막 WinUI 3 창을 `Close()`하면 디스패처가 종료 절차에 들어가 이후 새 창을 열 때 `0xc0000005` 액세스 위반으로 크래시합니다. 따라서 애니메이션 중 **실제 원본 창은 절대 닫지 않습니다.**
- **채택 방식 (2단계 안전 숨김)**:
  1. **기본 경로 (Layered Alpha 0)**: 원본 HWND의 기존 `GWL_EXSTYLE`을 저장한 뒤 일시적으로 `WS_EX_LAYERED`를 추가하고 `SetLayeredWindowAttributes(ownerHwnd, 0, 0, LWA_ALPHA)`로 투명화합니다. 작업표시줄 아이콘이 깜빡이며 사라지지 않고, 복구 시 알파를 `255`로 되돌린 뒤 원래 `WS_EX_LAYERED`가 없던 창이면 스타일을 원복해 DWM 하드웨어 플립 모델 성능을 100% 되돌립니다.
  2. **대체 경로 (Fallback)**: 자식 WebView2 HWND나 특수 GPU 드라이버에서 부모 `LWA_ALPHA=0` 전환 시 깜빡임이 관찰되면 `ShowWindow(ownerHwnd, SW_HIDE)` / `ShowWindow(ownerHwnd, SW_SHOWNOACTIVATE)`로 자동 전환하는 정책 옵션을 둡니다(단, 실기기에서 WebView2 포함 창 기준 사전 확인 필수).
- **원자적 전환 순서 (Flicker-Free Order)**:
  - 숨김 시: `1) 스테이지 창에 1:1 복제본 렌더링 완료 -> 2) DwmFlush() 1회 동기화 -> 3) 원본 창 숨김 -> 4) 3D 애니메이션 시작`
  - 복구 시: `1) 모든 조각 Z=0 정합 -> 2) 원본 창 복구 -> 3) DwmFlush() 1회 동기화 -> 4) 스테이지 창 숨김 및 파괴 -> 5) 픽셀 버퍼 ZeroMemory 소거`

### 3.3 인프로세스 스냅샷 복제와 민감 영역 마스킹

- **허용되는 캡처 경로**:
  1. WinUI 3 `RenderTargetBitmap.RenderAsync(rootElement)`로 현재 프로세스 내부 XAML 루트만 캡처하거나, `ElementCompositionPreview.GetElementVisual` + `CompositionVisualSurface`로 GPU 내부 비주얼만 참조합니다.
  2. 불가피하게 Win32 경로를 쓸 때도 `GetWindowThreadProcessId(hwnd)`가 `GetCurrentProcessId()`와 일치하는지 먼저 검증한 뒤 `PrintWindow(hwnd, hdc, PW_RENDERFULLCONTENT)`만 허용합니다.
- **절대 금지되는 캡처 경로**:
  - `GetDC(IntPtr.Zero)` + `BitBlt` (다른 앱 창과 알림, 비밀번호 관리자가 그대로 찍힘)
  - `Graphics.CopyFromScreen` (동일한 바탕화면 전체 스크래핑 위험)
  - `Windows.Graphics.Capture` 전체 모니터 캡처
- **Display Affinity 일관성 규칙**:
  - 원본 창에 `WDA_EXCLUDEFROMCAPTURE` 또는 `WDA_MONITOR`가 설정되어 있으면, 투명 스테이지 창에도 **반드시 동일한 `SetWindowDisplayAffinity`를 복사**하거나, 설정에 실패하면 애니메이션을 즉시 취소합니다. 화면 녹화 방지 창을 일반 캡처 가능 오버레이로 복제하는 보안 우회를 차단하기 위함입니다.
- **사전 민감 영역 레닥션(Pre-Capture Redaction)**:
  - 스냅샷을 뜨기 직전, 앱이 등록한 민감 영역 목록(`Password`, `Secret`, `Payment`, `Pii`, `UntrustedWebView`)에 2px 안전 패딩을 더해 불투명 마스킹 박스로 덮거나, 캡처 직후 픽셀 버퍼에서 해당 사각형을 중립 색으로 덮어씁니다.
  - 민감 영역의 좌표가 비정상(음수 크기, `NaN`, 창 밖 오프셋 오류)이면 **Fail-Closed 원칙으로 캡처 전체를 거부**합니다.

---

## 4. UI 애니메이션 15종 보안 위협 모델과 강제 통제

이 표의 15개 항목은 `animation/security/audit_animation_security.py` 정적 감사기와 `SecureStageAnimation.Tests` 단위 테스트, 그리고 GitHub Actions 주간 워크플로에서 매번 자동으로 검증됩니다.

| ID | 위협 항목 | 관련 CWE / 기준 | 공격 또는 사고 시나리오 | 강제 통제 (코드 및 CI) |
|---|---|---|---|---|
| ANIM-01 | 바탕화면 및 타 창 화면 캡처 | CWE-200 | `GetDC(NULL)` / `BitBlt` / `CopyFromScreen`으로 겹쳐 있던 은행 창이나 비밀번호 관리자 화면을 복제 | 정적 감사기에서 금지 API 차단 + `StageSecurityPolicy`의 `OwnerProcessId == CurrentProcessId` 강제 |
| ANIM-02 | 클릭재킹 및 입력 가로채기 | CWE-1021 | 투명 오버레이가 마우스 클릭이나 키보드 입력을 가로채거나 포커스를 뺏음 | `WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW` 3종 필수 검증 (누락 시 실패) |
| ANIM-03 | 영구 최상위(TOPMOST) 남용 | CWE-1021 | `WS_EX_TOPMOST` / `HWND_TOPMOST`가 UAC나 다른 앱 위를 계속 덮음 | `WS_EX_TOPMOST` 기본 금지, 소유자 바로 위 Z-Order 배치 원칙 + 포커스 이탈 시 즉시 Abort |
| ANIM-04 | DLL 검색 순서 하이재킹 | CWE-427 | `[DllImport("user32.dll")]`에 검색 경로 제한이 없어 앱 폴더의 악성 DLL 로드 | 모든 P/Invoke에 `[DefaultDllImportSearchPaths(DllImportSearchPath.System32)]` 필수 |
| ANIM-05 | 비인가 네이티브 DLL 로드 | CWE-829 | 애니메이션 코드가 임의 DLL이나 서명 없는 외부 네이티브 라이브러리 호출 | 허용 목록(`user32.dll`, `dwmapi.dll`, `kernel32.dll`) 외 네이티브 임포트 전면 차단 |
| ANIM-06 | 비관리 `unsafe` 메모리 연산 | CWE-119 | 픽셀 버퍼 포인터 조작 중 버퍼 오버런 또는 UAF 발생 | `unsafe` 키워드, `Marshal.Copy` 무검증 오프셋, `AllowUnsafeBlocks` 전면 금지 |
| ANIM-07 | 동적 XAML 및 코드 인젝션 | CWE-94 | 애니메이션 정의를 문자열로 받아 `XamlReader.Load`, `eval`, `innerHTML` 실행 | 정적 감사기에서 동적 파서/실행 API 및 `Process.Start` 전면 차단 |
| ANIM-08 | UI 모듈 내 숨은 네트워크 통신 | CWE-918 | 애니메이션 에셋 다운로드, 텔레메트리 전송, 외부 폰트 로드 | `HttpClient`, `WebClient`, `Socket`, `fetch`, `XMLHttpRequest`, 외부 `https://` 에셋 전면 차단 |
| ANIM-09 | 스냅샷 디스크 및 클립보드 유출 | CWE-312 | 디버깅용으로 남긴 스냅샷 PNG 저장, 클립보드 복사, 레지스트리 기록 | 파일 쓰기, 클립보드 쓰기, 레지스트리 쓰기 API 차단 + 픽셀 버퍼 `ZeroMemory` 강제 |
| ANIM-10 | 무한 루프 및 좀비 오버레이 | CWE-404 | 예외나 무한 타이머로 실제 앱 창이 숨겨진 채 영원히 복구되지 않음 | `MaxDurationMs <= 2000`, 독립 워치독 만료 강제 복구, `OverlayLifecycleStateMachine` 멱등 `AbortAndRestore` |
| ANIM-11 | GPU 및 RAM 정수 오버플로우 DoS | CWE-190 / CWE-770 | 다중 8K 모니터 확장 또는 조각 10,000개로 4바이트 픽셀 버퍼 오버플로우 및 TDR 유발 | 단일 모니터 작업 영역 클램프, 최대 4096x2160, 픽셀 예산 64MB 상한, 최대 조각 32개, `checked` 곱셈 |
| ANIM-12 | 민감 화면(비밀번호/결제) 비마스킹 | CWE-359 | 비밀번호 표시 상태나 API 키가 3D 복제 스냅샷에 그대로 노출 | `SensitiveRegionRedactor` 사전 마스킹 + 유효하지 않은 민감 영역 좌표 시 캡처 거부(Fail-Closed) |
| ANIM-13 | Display Affinity 보호 우회 | CWE-200 | 화면 녹화 방지(`WDA_EXCLUDEFROMCAPTURE`) 창을 일반 오버레이에 복제해 녹화 가능해짐 | 원본 창의 Display Affinity를 스테이지 창에 동일 복사, 불일치 시 애니메이션 거부 |
| ANIM-14 | WinUI 3 마지막 창 닫힘 크래시 | CWE-755 | 실제 창을 숨기지 않고 닫았다가 다시 열려다 `0xc0000005` 발생 | 원본 창 `Close()` 금지, 숨김 후 복구 계약 강제 |
| ANIM-15 | 하드코딩 시크릿 및 내부 정보 유출 | CWE-798 | 오픈소스 애니메이션 코드나 데모에 API 키, 내부 도메인, 사설 키 혼입 | 정적 감사기 및 저장소 전체 `repo-hygiene` CI에서 시크릿 패턴 상시 차단 |

---

## 5. 핵심 알고리즘 요약 (3D 원근 투영과 감쇠 스프링)

`Anamorphic3DPlanner`는 각 시각 조각 `i`에 대해 정규화 시간 `u = clamp((t - delay_i) / pieceDuration_i, 0, 1)`를 계산하고, 감쇠 조화 진동자(Underdamped Harmonic Oscillator)와 3D 원근 투영 행렬을 합성합니다.

### 감쇠 스프링 응답 함수
$$f(u) = 1 - e^{-\zeta \omega u} \left( \cos(\omega_d u) + \frac{\zeta}{\sqrt{1 - \zeta^2}} \sin(\omega_d u) \right), \quad \omega_d = \omega \sqrt{1 - \zeta^2}$$

- 끝점 정합 보장: `u >= 1.0`에서는 부동소수점 잔차를 남기지 않고 정확히 `f(1) = 1.0`, `Z = 0`, `rotX = 0`, `rotY = 0`, `scale = 1.0`으로 스냅합니다.
- 모든 입력 파라미터(`focalDepth`, `dampingRatio`, `angularFrequency`, `maxPopOutZ`)는 생성 시점에 유한수(`double.IsFinite`)와 안전 범위 검증을 통과해야 하며, 결과 행렬의 16개 원소 모두 `NaN`/`Infinity`가 아님을 보장합니다.

### 시차 그림자 계산
- 조각의 돌출 높이 `z > 0`일 때만 그림자가 활성화됩니다.
- 광원을 화면 상단 좌측에 가정하여 `shadowOffsetX = z * 0.18`, `shadowOffsetY = z * 0.28`, `shadowBlur = 4 + z * 0.24`, `shadowOpacity = clamp(0.10 + (z / 160) * 0.32, 0, 0.48)`로 계산합니다.
- `z -> 0`이 되면 그림자가 부드럽게 사라져, 실제 창으로 교체되는 순간 시각적 이음새가 남지 않습니다.

---

## 6. 지속적 보안 체크 운영 설계

UI 코드는 기능 수정이 잦아 처음에 지킨 보안 규칙이 몇 주 뒤 PR에서 쉽게 깨집니다. 이를 막기 위해 다음 3중 자동 게이트를 상시 가동합니다.

1. **PR / Push 즉시 차단 게이트 (`animation/security/animation-security.workflow.yml` -> `.github/workflows/animation-security.yml`)**:
   - Core 엔진 + 적대적 보안 회귀 테스트(`.NET 8`, `.NET 9`)
   - Windows 러너 Win32/WinUI 3 어댑터 컴파일 검사
   - `audit_animation_security.py --strict` 15종 정적 규칙 스캔 (단 1건이라도 발견 시 빌드 실패)
2. **주간 정기 보안 감사 (`schedule: cron '0 3 * * 1'`)**:
   - 코드 변경이 없더라도 매주 최신 러너/런타임 환경에서 회귀와 정책 위반 여부를 다시 확인합니다.
3. **SARIF 2.1.0 표준 출력**:
   - `--sarif` 옵션으로 생성된 리포트를 GitHub Security 탭이나 사내 보안 대시보드에 바로 연동할 수 있습니다.

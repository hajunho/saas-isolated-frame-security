using System;
using System.Collections.Generic;
using SecureStageAnimation.Core;

namespace SecureStageAnimation.WinUI3;

/// <summary>
/// In-process visual snapshot contract implemented by the WinUI 3 host window using
/// RenderTargetBitmap.RenderAsync(rootElement) or CompositionVisualSurface.
/// Implementations must NEVER call desktop capture APIs (ANIM-01).
/// </summary>
public interface IInProcessVisualCapturer
{
    StageSnapshotBuffer CaptureRootVisualBgra(nint ownerHwnd, int width, int height, long maxPixelBufferBytes);
}

/// <summary>
/// DirectComposition / Microsoft.UI.Composition transparent stage renderer contract.
/// </summary>
public interface IDirectCompositionStageHost
{
    nint CreateTransparentStageWindow(RectI stageBounds, OverlayExStyleFlags exStyle, WindowDisplayAffinity affinity);
    void UploadRedactedSnapshot(StageSnapshotBuffer redactedSnapshot);
    void RenderFrame(StageFramePlan framePlan);
    void DestroyStageWindow();
}

/// <summary>
/// High-level WinUI 3 coordinator that wires SafeWin32Interop, an in-process visual capturer,
/// and a DirectComposition stage host into OverlayLifecycleStateMachine.
/// </summary>
public sealed class AnamorphicStageCoordinator
{
    private readonly StageSecurityPolicy _policy;
    private readonly OverlayLifecycleStateMachine _stateMachine;
    private readonly IInProcessVisualCapturer _capturer;
    private readonly IDirectCompositionStageHost _stageHost;

    public AnamorphicStageCoordinator(
        IInProcessVisualCapturer capturer,
        IDirectCompositionStageHost stageHost,
        StageSecurityPolicy? policy = null,
        AnamorphicCameraConfig? camera = null)
    {
        _capturer = capturer ?? throw new ArgumentNullException(nameof(capturer));
        _stageHost = stageHost ?? throw new ArgumentNullException(nameof(stageHost));
        _policy = policy ?? StageSecurityPolicy.Default;
        _stateMachine = new OverlayLifecycleStateMachine(_policy, camera);
    }

    public void RequestImmediateAbort(AbortReason reason) => _stateMachine.RequestAbort(reason);

    public AnimationRunSummary RunWithCustomPlatformHost(
        IStagePlatformHost platformHost,
        PreflightContext context,
        IReadOnlyList<UiSliceDescriptor> slices,
        IReadOnlyList<SensitiveRegionDescriptor> sensitiveRegions,
        StageAnimationMode mode,
        int totalDurationMs,
        IReadOnlyList<int> frameTimestampsMs)
    {
        return _stateMachine.Run(
            platformHost,
            context,
            slices,
            sensitiveRegions,
            mode,
            totalDurationMs,
            frameTimestampsMs);
    }

    /// <summary>
    /// Executes the full Windows 11 WinUI 3 animation sequence.
    /// Fails closed with PlatformNotSupportedException on non-Windows hosts.
    /// </summary>
    public AnimationRunSummary RunOnWindows11(
        nint ownerHwnd,
        IReadOnlyList<UiSliceDescriptor> slices,
        IReadOnlyList<SensitiveRegionDescriptor> sensitiveRegions,
        StageAnimationMode mode = StageAnimationMode.ExplodeAndReassemble,
        int totalDurationMs = 950,
        int frameStepMs = 16,
        bool isSoftwareRenderer = false)
    {
        SafeWin32Interop.EnsureWindows10OrLater();

        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041))
        {
            throw new PlatformNotSupportedException("Windows 10 2004 / Windows 11 required.");
        }

        if (frameStepMs < 4 || frameStepMs > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(frameStepMs), "Frame step must be in [4, 100] ms.");
        }

        int currentPid = SafeWin32Interop.GetCurrentProcessIdSafe();
        int ownerPid = SafeWin32Interop.GetWindowProcessIdSafe(ownerHwnd);
        bool minimized = SafeWin32Interop.IsWindowMinimized(ownerHwnd);
        bool reducedMotion = SafeWin32Interop.IsReducedMotionEnabled();
        bool isRemote = SafeWin32Interop.IsRemoteDesktopSession();

        RectI ownerBounds = SafeWin32Interop.TryGetExtendedFrameBounds(ownerHwnd, out RectI b) ? b : default;
        RectI workArea = SafeWin32Interop.TryGetOwnerMonitorWorkArea(ownerHwnd, out RectI w) ? w : default;
        WindowDisplayAffinity ownerAffinity = ownerPid == currentPid && ownerHwnd != nint.Zero
            ? SafeWin32Interop.GetDisplayAffinitySafe(ownerHwnd)
            : WindowDisplayAffinity.None;

        var context = new PreflightContext(
            OwnerWindowHandle: ownerHwnd,
            CurrentProcessId: currentPid,
            OwnerProcessId: ownerPid,
            OwnerScreenBounds: ownerBounds,
            MonitorWorkArea: workArea,
            PlannedOverlayStyle: SafeWin32Interop.RecommendedStageExStyle,
            OwnerDisplayAffinity: ownerAffinity,
            PlannedStageDisplayAffinity: ownerAffinity,
            IsOwnerMinimized: minimized,
            ReducedMotionEnabled: reducedMotion,
            IsRemoteSession: isRemote,
            IsSoftwareRenderer: isSoftwareRenderer);

        var timestamps = new List<int>();
        for (int t = 0; t <= totalDurationMs; t += frameStepMs)
        {
            timestamps.Add(t);
        }

        if (timestamps.Count == 0 || timestamps[^1] != totalDurationMs)
        {
            timestamps.Add(totalDurationMs);
        }

        var winHost = new Win32StagePlatformHost(_capturer, _stageHost, _policy);
        return _stateMachine.Run(
            winHost,
            context,
            slices,
            sensitiveRegions,
            mode,
            totalDurationMs,
            timestamps);
    }

    private sealed class Win32StagePlatformHost : IStagePlatformHost
    {
        private readonly IInProcessVisualCapturer _capturer;
        private readonly IDirectCompositionStageHost _stageHost;
        private readonly StageSecurityPolicy _policy;
        private nint _savedOwnerExStyle;
        private bool _hasSavedStyle;

        public Win32StagePlatformHost(
            IInProcessVisualCapturer capturer,
            IDirectCompositionStageHost stageHost,
            StageSecurityPolicy policy)
        {
            _capturer = capturer;
            _stageHost = stageHost;
            _policy = policy;
        }

        public StageSnapshotBuffer CaptureInProcessOwnerVisual(PreflightContext context, long maxPixelBufferBytes)
        {
            return _capturer.CaptureRootVisualBgra(
                context.OwnerWindowHandle,
                context.OwnerScreenBounds.Width,
                context.OwnerScreenBounds.Height,
                maxPixelBufferBytes);
        }

        public void CreateAndPresentOverlay(
            RectI stageBounds,
            OverlayExStyleFlags exStyle,
            WindowDisplayAffinity affinity,
            StageSnapshotBuffer redactedSnapshot)
        {
            if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041))
            {
                throw new PlatformNotSupportedException();
            }

            PolicyValidationResult styleCheck = _policy.ValidateOverlayExStyle(exStyle);
            if (!styleCheck.IsAllowed)
            {
                throw new InvalidOperationException(styleCheck.Reason);
            }

            nint stageHwnd = _stageHost.CreateTransparentStageWindow(stageBounds, exStyle, affinity);
            if (affinity != WindowDisplayAffinity.None && !SafeWin32Interop.TrySetDisplayAffinitySafe(stageHwnd, affinity))
            {
                _stageHost.DestroyStageWindow();
                throw new InvalidOperationException("ANIM-13: Failed to apply owner display affinity to stage overlay.");
            }

            _stageHost.UploadRedactedSnapshot(redactedSnapshot);
        }

        public void WaitForNextDwmFrame()
        {
            if (OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041))
            {
                SafeWin32Interop.FlushDwmFrame();
            }
        }

        public void HideOwnerWindow(nint ownerHwnd)
        {
            if (OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041))
            {
                _savedOwnerExStyle = SafeWin32Interop.HideOwnerWithLayeredAlpha(ownerHwnd);
                _hasSavedStyle = true;
            }
        }

        public void RenderStageFrame(StageFramePlan framePlan)
        {
            _stageHost.RenderFrame(framePlan);
        }

        public void RestoreOwnerWindow(nint ownerHwnd)
        {
            if (OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041) && _hasSavedStyle)
            {
                SafeWin32Interop.RestoreOwnerWithLayeredAlpha(ownerHwnd, _savedOwnerExStyle);
            }
        }

        public void DestroyOverlay()
        {
            _stageHost.DestroyStageWindow();
        }
    }
}

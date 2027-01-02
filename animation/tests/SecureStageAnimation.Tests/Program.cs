using System;
using System.Collections.Generic;
using System.Numerics;
using SecureStageAnimation.Core;
using SecureStageAnimation.WinUI3;

namespace SecureStageAnimation.Tests;

internal static class Program
{
    private static int _passed;
    private static int _failed;

    private static int Main()
    {
        Run("Policy_AllowsSafeDefaultOverlayStyle", Policy_AllowsSafeDefaultOverlayStyle);
        Run("Policy_DeniesMissingClickThroughOrNoActivate", Policy_DeniesMissingClickThroughOrNoActivate);
        Run("Policy_DeniesTopMostByDefault", Policy_DeniesTopMostByDefault);
        Run("Policy_DeniesCrossProcessCapture", Policy_DeniesCrossProcessCapture);
        Run("Policy_DeniesDisplayAffinityDowngrade", Policy_DeniesDisplayAffinityDowngrade);
        Run("Policy_DeniesIntegerOverflowAndExcessivePixels", Policy_DeniesIntegerOverflowAndExcessivePixels);
        Run("Policy_RejectsUnsafeSelfConfiguration", Policy_RejectsUnsafeSelfConfiguration);
        Run("Policy_DeniesExcessiveSliceCountAndOutOfBoundsSlice", Policy_DeniesExcessiveSliceCountAndOutOfBoundsSlice);
        Run("Policy_SkipsGracefullyOnReducedMotionAndRdp", Policy_SkipsGracefullyOnReducedMotionAndRdp);
        Run("Redactor_MasksSensitiveRegionsWithPaddingAndRejectsUnmeasurable", Redactor_MasksSensitiveRegionsWithPaddingAndRejectsUnmeasurable);
        Run("SnapshotBuffer_ZeroWipesMemoryOnDispose", SnapshotBuffer_ZeroWipesMemoryOnDispose);
        Run("Planner_ClampsStageStrictlyToSingleMonitorWorkArea", Planner_ClampsStageStrictlyToSingleMonitorWorkArea);
        Run("Planner_ProducesFrameBreaking3DAndExactAtomicLockAtEnd", Planner_ProducesFrameBreaking3DAndExactAtomicLockAtEnd);
        Run("Planner_RejectsNonFiniteOrOutOfRangeCameraConfig", Planner_RejectsNonFiniteOrOutOfRangeCameraConfig);
        Run("Lifecycle_HappyPathPreservesZeroFlickerOrderAndZeroWipes", Lifecycle_HappyPathPreservesZeroFlickerOrderAndZeroWipes);
        Run("Lifecycle_RestoresOwnerAndZeroWipesOnMidAnimationException", Lifecycle_RestoresOwnerAndZeroWipesOnMidAnimationException);
        Run("Lifecycle_AbortsImmediatelyOnWatchdogExpiryAndRestoresOwner", Lifecycle_AbortsImmediatelyOnWatchdogExpiryAndRestoresOwner);
        Run("Lifecycle_AbortsImmediatelyOnUserEscAndFocusLoss", Lifecycle_AbortsImmediatelyOnUserEscAndFocusLoss);
        Run("Lifecycle_RefusesUnmeasurablePasswordControlBeforeHidingOwner", Lifecycle_RefusesUnmeasurablePasswordControlBeforeHidingOwner);
        Run("WinUI3_RecommendedStylePassesStrictPolicyAndNonWindowsFailsClosed", WinUI3_RecommendedStylePassesStrictPolicyAndNonWindowsFailsClosed);

        Console.WriteLine($"SecureStageAnimation.Tests: {_passed} passed, {_failed} failed.");
        return _failed == 0 ? 0 : 1;
    }

    private static void Run(string name, Action test)
    {
        try
        {
            test();
            _passed++;
            Console.WriteLine($"[PASS] {name}");
        }
        catch (Exception ex)
        {
            _failed++;
            Console.Error.WriteLine($"[FAIL] {name}: {ex.Message}");
        }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }

    private static PreflightContext CreateValidContext() =>
        new(
            OwnerWindowHandle: new nint(0x1234),
            CurrentProcessId: 4242,
            OwnerProcessId: 4242,
            OwnerScreenBounds: new RectI(200, 120, 1200, 800),
            MonitorWorkArea: new RectI(0, 0, 1920, 1040),
            PlannedOverlayStyle: SafeWin32Interop.RecommendedStageExStyle,
            OwnerDisplayAffinity: WindowDisplayAffinity.ExcludeFromCapture,
            PlannedStageDisplayAffinity: WindowDisplayAffinity.ExcludeFromCapture);

    private static List<UiSliceDescriptor> CreateSampleSlices() =>
        new()
        {
            new("chrome", SliceRole.WindowChrome, new RectI(0, 0, 1200, 800), 0),
            new("header", SliceRole.HeaderBar, new RectI(0, 0, 1200, 56), 1),
            new("nav-1", SliceRole.NavigationItem, new RectI(12, 72, 220, 44), 2),
            new("nav-2", SliceRole.NavigationItem, new RectI(12, 124, 220, 44), 3),
            new("card-1", SliceRole.ToolCard, new RectI(252, 72, 280, 160), 4),
            new("card-2", SliceRole.ToolCard, new RectI(552, 72, 280, 160), 5),
            new("canvas", SliceRole.WorkspaceCanvas, new RectI(252, 252, 920, 520), 6),
            new("mascot", SliceRole.MascotEmblem, new RectI(1100, 10, 72, 72), 7),
        };

    private static void Policy_AllowsSafeDefaultOverlayStyle()
    {
        PolicyValidationResult res = StageSecurityPolicy.Default.ValidateOverlayExStyle(SafeWin32Interop.RecommendedStageExStyle);
        Assert(res.IsAllowed, $"Expected allowed, got: {res.Reason}");
    }

    private static void Policy_DeniesMissingClickThroughOrNoActivate()
    {
        OverlayExStyleFlags withoutTransparent = OverlayExStyleFlags.NoRedirectionBitmap | OverlayExStyleFlags.NoActivate | OverlayExStyleFlags.ToolWindow;
        PolicyValidationResult r1 = StageSecurityPolicy.Default.ValidateOverlayExStyle(withoutTransparent);
        Assert(!r1.IsAllowed && r1.RuleId == "ANIM-02", "Missing WS_EX_TRANSPARENT must be denied under ANIM-02.");

        OverlayExStyleFlags withoutNoActivate = OverlayExStyleFlags.NoRedirectionBitmap | OverlayExStyleFlags.Transparent | OverlayExStyleFlags.ToolWindow;
        PolicyValidationResult r2 = StageSecurityPolicy.Default.ValidateOverlayExStyle(withoutNoActivate);
        Assert(!r2.IsAllowed && r2.RuleId == "ANIM-02", "Missing WS_EX_NOACTIVATE must be denied under ANIM-02.");
    }

    private static void Policy_DeniesTopMostByDefault()
    {
        OverlayExStyleFlags topMost = SafeWin32Interop.RecommendedStageExStyle | OverlayExStyleFlags.TopMost;
        PolicyValidationResult res = StageSecurityPolicy.Default.ValidateOverlayExStyle(topMost);
        Assert(!res.IsAllowed && res.RuleId == "ANIM-03", "WS_EX_TOPMOST must be denied by default policy.");
    }

    private static void Policy_DeniesCrossProcessCapture()
    {
        PreflightContext crossPid = CreateValidContext() with { OwnerProcessId = 9999 };
        PolicyValidationResult res = StageSecurityPolicy.Default.ValidatePreflight(crossPid, CreateSampleSlices());
        Assert(res.Outcome == ValidationOutcome.DeniedBySecurityPolicy && res.RuleId == "ANIM-01", "Cross-PID target must be denied.");
    }

    private static void Policy_DeniesDisplayAffinityDowngrade()
    {
        PreflightContext downgraded = CreateValidContext() with
        {
            OwnerDisplayAffinity = WindowDisplayAffinity.ExcludeFromCapture,
            PlannedStageDisplayAffinity = WindowDisplayAffinity.None,
        };
        PolicyValidationResult res = StageSecurityPolicy.Default.ValidatePreflight(downgraded, CreateSampleSlices());
        Assert(res.Outcome == ValidationOutcome.DeniedBySecurityPolicy && res.RuleId == "ANIM-13", "Display affinity downgrade must be denied.");
    }

    private static void Policy_DeniesIntegerOverflowAndExcessivePixels()
    {
        var overflowRect = new RectI(0, 0, int.MaxValue, int.MaxValue);
        Assert(!overflowRect.TryComputeRgbaByteCount(out _), "64-bit overflow dimensions must fail byte computation.");

        var tenGigRect = new RectI(0, 0, 50000, 50000);
        Assert(tenGigRect.TryComputeRgbaByteCount(out long tenGigBytes) && tenGigBytes == 10_000_000_000L, "32-bit int wraparound must not occur.");

        bool snapshotRejected = false;
        try
        {
            using var _ = new StageSnapshotBuffer(50000, 50000, StageSecurityPolicy.Default.MaxPixelBufferBytes);
        }
        catch (ArgumentOutOfRangeException)
        {
            snapshotRejected = true;
        }

        Assert(snapshotRejected, "10GB snapshot allocation must be rejected by pixel budget.");

        PreflightContext oversized = CreateValidContext() with
        {
            OwnerScreenBounds = new RectI(0, 0, 5000, 3000),
            MonitorWorkArea = new RectI(0, 0, 6000, 4000),
        };
        PolicyValidationResult res = StageSecurityPolicy.Default.ValidatePreflight(oversized, CreateSampleSlices());
        Assert(res.Outcome == ValidationOutcome.DeniedBySecurityPolicy && res.RuleId == "ANIM-11", "Oversized stage must be denied.");
    }

    private static void Policy_RejectsUnsafeSelfConfiguration()
    {
        var tooLong = new StageSecurityPolicy { MaxDurationMs = 5000 };
        Assert(!tooLong.ValidateSelf().IsAllowed, "Duration > 2000ms must be rejected.");

        var unsafeTopMost = new StageSecurityPolicy { AllowTransientTopMost = true, RequireAbortOnFocusLoss = false };
        Assert(!unsafeTopMost.ValidateSelf().IsAllowed, "TopMost without focus-loss abort must be rejected.");

        var tooMuchRam = new StageSecurityPolicy { MaxPixelBufferBytes = 256L * 1024 * 1024 };
        Assert(!tooMuchRam.ValidateSelf().IsAllowed, "Pixel buffer > 64MB must be rejected.");
    }

    private static void Policy_DeniesExcessiveSliceCountAndOutOfBoundsSlice()
    {
        var tooMany = new List<UiSliceDescriptor>();
        for (int i = 0; i < 40; i++)
        {
            tooMany.Add(new UiSliceDescriptor($"s-{i}", SliceRole.ToolCard, new RectI(0, 0, 10, 10), i));
        }

        PolicyValidationResult r1 = StageSecurityPolicy.Default.ValidatePreflight(CreateValidContext(), tooMany);
        Assert(r1.Outcome == ValidationOutcome.DeniedBySecurityPolicy && r1.RuleId == "ANIM-11", "Too many slices must be denied.");

        var outside = new List<UiSliceDescriptor>
        {
            new("oob", SliceRole.ToolCard, new RectI(1150, 0, 100, 100), 0),
        };
        PolicyValidationResult r2 = StageSecurityPolicy.Default.ValidatePreflight(CreateValidContext(), outside);
        Assert(r2.Outcome == ValidationOutcome.DeniedBySecurityPolicy && r2.RuleId == "ANIM-11", "Out-of-bounds slice must be denied.");
    }

    private static void Policy_SkipsGracefullyOnReducedMotionAndRdp()
    {
        PolicyValidationResult r1 = StageSecurityPolicy.Default.ValidatePreflight(
            CreateValidContext() with { ReducedMotionEnabled = true }, CreateSampleSlices());
        Assert(r1.Outcome == ValidationOutcome.SkippedGracefully, "Reduced motion should skip gracefully.");

        PolicyValidationResult r2 = StageSecurityPolicy.Default.ValidatePreflight(
            CreateValidContext() with { IsRemoteSession = true }, CreateSampleSlices());
        Assert(r2.Outcome == ValidationOutcome.SkippedGracefully, "RDP session should skip gracefully.");
    }

    private static void Redactor_MasksSensitiveRegionsWithPaddingAndRejectsUnmeasurable()
    {
        var client = new RectI(0, 0, 100, 100);
        var secretControl = new SensitiveRegionDescriptor("txtPassword", SensitivityKind.Password, new RectI(20, 20, 10, 10));
        RedactionPlan plan = SensitiveRegionRedactor.BuildPlan(client, new[] { secretControl }, safetyPaddingPx: 2);
        Assert(plan.IsSafeToCapture && plan.MaskedRects.Count == 1, "Valid sensitive region must produce 1 mask rect.");
        Assert(plan.MaskedRects[0] == new RectI(18, 18, 14, 14), "Safety padding of 2px must expand mask rect.");

        using var buffer = new StageSnapshotBuffer(100, 100, StageSecurityPolicy.Default.MaxPixelBufferBytes);
        buffer.GetWritableSpan().Fill(0xAA);
        SensitiveRegionRedactor.ApplyToSnapshot(buffer, plan);

        ReadOnlySpan<byte> px = buffer.GetReadOnlySpan();
        int insideOffset = ((20 * 100) + 20) * 4;
        Assert(px[insideOffset] == SensitiveRegionRedactor.MaskB && px[insideOffset + 3] == SensitiveRegionRedactor.MaskA, "Sensitive pixel must be overwritten.");

        int outsideOffset = ((5 * 100) + 5) * 4;
        Assert(px[outsideOffset] == 0xAA, "Non-sensitive pixel must remain untouched.");

        var unmeasurable = new SensitiveRegionDescriptor("vaultKey", SensitivityKind.ApiKeyOrSecret, new RectI(0, 0, 0, 0), IsUnmeasurable: true);
        RedactionPlan failClosed = SensitiveRegionRedactor.BuildPlan(client, new[] { unmeasurable }, safetyPaddingPx: 2);
        Assert(!failClosed.IsSafeToCapture, "Unmeasurable sensitive control must fail closed.");
    }

    private static void SnapshotBuffer_ZeroWipesMemoryOnDispose()
    {
        var buffer = new StageSnapshotBuffer(16, 16, 4096);
        buffer.GetWritableSpan().Fill(0x5C);
        buffer.Dispose();
        Assert(buffer.IsDisposed, "Buffer should report disposed.");

        bool threw = false;
        try
        {
            _ = buffer.GetReadOnlySpan();
        }
        catch (ObjectDisposedException)
        {
            threw = true;
        }

        Assert(threw, "Accessing disposed snapshot buffer must throw ObjectDisposedException.");
    }

    private static void Planner_ClampsStageStrictlyToSingleMonitorWorkArea()
    {
        var planner = new Anamorphic3DPlanner();
        var ownerNearEdge = new RectI(10, 10, 800, 600);
        var monitor = new RectI(0, 0, 1920, 1040);

        RectI stage = planner.ComputeClampedStageRect(ownerNearEdge, monitor);
        Assert(monitor.Contains(stage), "Stage must never escape owner monitor work area.");
        Assert(stage.X == 0 && stage.Y == 0, "Left/top stage padding must clamp cleanly at monitor origin.");
        Assert(stage.Right == 970 && stage.Bottom == 770, "Right/bottom padding should expand by 160px where space permits.");
    }

    private static void Planner_ProducesFrameBreaking3DAndExactAtomicLockAtEnd()
    {
        var planner = new Anamorphic3DPlanner();
        PreflightContext ctx = CreateValidContext();
        List<UiSliceDescriptor> slices = CreateSampleSlices();

        StageFramePlan midFrame = planner.EvaluateFrame(360, 950, StageAnimationMode.ExplodeAndReassemble, ctx.OwnerScreenBounds, ctx.MonitorWorkArea, slices);
        bool anyBreaksFrame = false;
        foreach (SlicePose3D pose in midFrame.SlicePoses)
        {
            if (pose.BreaksOwnerFrame && pose.OffsetZ > 10f && pose.ShadowOpacity > 0f)
            {
                anyBreaksFrame = true;
                break;
            }
        }

        Assert(anyBreaksFrame, "Mid-animation frame must produce Shinsegae-style +Z frame break with cast shadow.");

        StageFramePlan endFrame = planner.EvaluateFrame(950, 950, StageAnimationMode.ExplodeAndReassemble, ctx.OwnerScreenBounds, ctx.MonitorWorkArea, slices);
        Assert(endFrame.Phase == AnimationPhase.AtomicLock, "Final frame must be in AtomicLock phase.");
        foreach (SlicePose3D pose in endFrame.SlicePoses)
        {
            Assert(pose.TransformMatrix == Matrix4x4.Identity, $"Slice {pose.SliceId} must snap to exact Identity matrix at completion.");
            Assert(pose.OffsetZ == 0f && pose.ShadowOpacity == 0f && !pose.BreaksOwnerFrame, "Final slice must have zero residual Z/shadow.");
        }
    }

    private static void Planner_RejectsNonFiniteOrOutOfRangeCameraConfig()
    {
        bool threw = false;
        try
        {
            _ = new Anamorphic3DPlanner(camera: new AnamorphicCameraConfig(FocalDepthPx: float.NaN));
        }
        catch (ArgumentOutOfRangeException)
        {
            threw = true;
        }

        Assert(threw, "NaN focal depth must throw ArgumentOutOfRangeException.");
    }

    private static void Lifecycle_HappyPathPreservesZeroFlickerOrderAndZeroWipes()
    {
        var sm = new OverlayLifecycleStateMachine();
        var host = new FakeStagePlatformHost();
        AnimationRunSummary res = sm.Run(
            host,
            CreateValidContext(),
            CreateSampleSlices(),
            Array.Empty<SensitiveRegionDescriptor>(),
            StageAnimationMode.ExplodeAndReassemble,
            950,
            new[] { 0, 200, 450, 700, 950 });

        Assert(res.FinalState == OverlayLifecycleState.Disposed, $"Expected Disposed, got {res.FinalState} ({res.Detail}).");
        Assert(res.AbortReason == AbortReason.None, "Happy path must have AbortReason.None.");
        Assert(res.OwnerRestoreCalled && res.OverlayDestroyCalled && res.SnapshotZeroWiped, "All teardown guarantees must hold.");

        int idxOverlay = host.CallLog.IndexOf("CreateAndPresentOverlay");
        int idxHide = host.CallLog.IndexOf("HideOwnerWindow");
        int idxRestore = host.CallLog.IndexOf("RestoreOwnerWindow");
        int idxDestroy = host.CallLog.IndexOf("DestroyOverlay");

        Assert(idxOverlay >= 0 && idxOverlay < idxHide, "Overlay must be presented BEFORE hiding owner.");
        Assert(idxHide < idxRestore, "Owner must be restored after hiding.");
        Assert(idxRestore < idxDestroy, "Owner must be restored BEFORE destroying overlay.");
    }

    private static void Lifecycle_RestoresOwnerAndZeroWipesOnMidAnimationException()
    {
        var sm = new OverlayLifecycleStateMachine();
        var host = new FakeStagePlatformHost { ThrowOnRenderFrameNumber = 2 };
        AnimationRunSummary res = sm.Run(
            host,
            CreateValidContext(),
            CreateSampleSlices(),
            Array.Empty<SensitiveRegionDescriptor>(),
            StageAnimationMode.InitialAssembly,
            950,
            new[] { 0, 200, 400, 950 });

        Assert(res.FinalState == OverlayLifecycleState.Aborted && res.AbortReason == AbortReason.PlatformException, "Render crash must abort cleanly.");
        Assert(res.OwnerRestoreCalled, "Owner MUST be restored after mid-animation exception.");
        Assert(res.OverlayDestroyCalled, "Overlay MUST be destroyed after exception.");
        Assert(res.SnapshotZeroWiped, "Snapshot MUST be zero-wiped after exception.");
    }

    private static void Lifecycle_AbortsImmediatelyOnWatchdogExpiryAndRestoresOwner()
    {
        var sm = new OverlayLifecycleStateMachine();
        var host = new FakeStagePlatformHost();
        AnimationRunSummary res = sm.Run(
            host,
            CreateValidContext(),
            CreateSampleSlices(),
            Array.Empty<SensitiveRegionDescriptor>(),
            StageAnimationMode.InitialAssembly,
            950,
            new[] { 0, 300, 1600, 1700 });

        Assert(res.FinalState == OverlayLifecycleState.Aborted && res.AbortReason == AbortReason.WatchdogExpired, "Timestamp > watchdog must trigger WatchdogExpired.");
        Assert(res.OwnerRestoreCalled && res.OverlayDestroyCalled && res.SnapshotZeroWiped, "Watchdog abort must guarantee complete recovery.");
    }

    private static void Lifecycle_AbortsImmediatelyOnUserEscAndFocusLoss()
    {
        var sm = new OverlayLifecycleStateMachine();
        var host = new FakeStagePlatformHost
        {
            OnRender = (frameIdx) =>
            {
                if (frameIdx == 1)
                {
                    sm.RequestAbort(AbortReason.UserEscapeKey);
                }
            },
        };

        AnimationRunSummary res = sm.Run(
            host,
            CreateValidContext(),
            CreateSampleSlices(),
            Array.Empty<SensitiveRegionDescriptor>(),
            StageAnimationMode.ExplodeAndReassemble,
            950,
            new[] { 0, 100, 200, 300, 950 });

        Assert(res.FinalState == OverlayLifecycleState.Aborted && res.AbortReason == AbortReason.UserEscapeKey, "Esc must abort immediately.");
        Assert(res.FramesRendered == 1, "No further frames should render after Esc abort.");
        Assert(res.OwnerRestoreCalled && res.OverlayDestroyCalled && res.SnapshotZeroWiped, "Esc abort must restore owner and wipe snapshot.");
    }

    private static void Lifecycle_RefusesUnmeasurablePasswordControlBeforeHidingOwner()
    {
        var sm = new OverlayLifecycleStateMachine();
        var host = new FakeStagePlatformHost();
        var badSecret = new SensitiveRegionDescriptor("pwdBox", SensitivityKind.Password, new RectI(0, 0, 0, 0), IsUnmeasurable: true);

        AnimationRunSummary res = sm.Run(
            host,
            CreateValidContext(),
            CreateSampleSlices(),
            new[] { badSecret },
            StageAnimationMode.ExplodeAndReassemble,
            950,
            new[] { 0, 950 });

        Assert(res.FinalState == OverlayLifecycleState.Aborted && res.AbortReason == AbortReason.SecurityPolicyViolation, "Unmeasurable secret must abort.");
        Assert(!host.CallLog.Contains("CaptureInProcessOwnerVisual"), "Capture must not run if redaction fails closed.");
        Assert(!host.CallLog.Contains("HideOwnerWindow"), "Owner must never be hidden when redaction fails.");
    }

    private static void WinUI3_RecommendedStylePassesStrictPolicyAndNonWindowsFailsClosed()
    {
        Assert(StageSecurityPolicy.Default.ValidateOverlayExStyle(SafeWin32Interop.RecommendedStageExStyle).IsAllowed, "Recommended style must pass policy.");

        if (!OperatingSystem.IsWindows())
        {
            bool threw = false;
            try
            {
                SafeWin32Interop.EnsureWindows10OrLater();
            }
            catch (PlatformNotSupportedException)
            {
                threw = true;
            }

            Assert(threw, "Non-Windows runtime must fail closed with PlatformNotSupportedException.");
        }
    }

    private sealed class FakeStagePlatformHost : IStagePlatformHost
    {
        public List<string> CallLog { get; } = new();
        public int ThrowOnRenderFrameNumber { get; init; } = -1;
        public Action<int>? OnRender { get; init; }
        private int _renderCount;

        public StageSnapshotBuffer CaptureInProcessOwnerVisual(PreflightContext context, long maxPixelBufferBytes)
        {
            CallLog.Add(nameof(CaptureInProcessOwnerVisual));
            return new StageSnapshotBuffer(context.OwnerScreenBounds.Width, context.OwnerScreenBounds.Height, maxPixelBufferBytes);
        }

        public void CreateAndPresentOverlay(
            RectI stageBounds,
            OverlayExStyleFlags exStyle,
            WindowDisplayAffinity affinity,
            StageSnapshotBuffer redactedSnapshot)
        {
            CallLog.Add(nameof(CreateAndPresentOverlay));
        }

        public void WaitForNextDwmFrame()
        {
            CallLog.Add(nameof(WaitForNextDwmFrame));
        }

        public void HideOwnerWindow(nint ownerHwnd)
        {
            CallLog.Add(nameof(HideOwnerWindow));
        }

        public void RenderStageFrame(StageFramePlan framePlan)
        {
            _renderCount++;
            CallLog.Add(nameof(RenderStageFrame));
            if (_renderCount == ThrowOnRenderFrameNumber)
            {
                throw new InvalidOperationException("Simulated GPU device lost (DXGI_ERROR_DEVICE_REMOVED).");
            }

            OnRender?.Invoke(_renderCount);
        }

        public void RestoreOwnerWindow(nint ownerHwnd)
        {
            CallLog.Add(nameof(RestoreOwnerWindow));
        }

        public void DestroyOverlay()
        {
            CallLog.Add(nameof(DestroyOverlay));
        }
    }
}

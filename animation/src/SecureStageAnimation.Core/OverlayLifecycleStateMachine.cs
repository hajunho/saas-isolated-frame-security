using System;
using System.Collections.Generic;

namespace SecureStageAnimation.Core;

public enum OverlayLifecycleState
{
    Idle = 0,
    PreFlightValidated = 1,
    CapturedAndRedacted = 2,
    OverlayPresented = 3,
    OwnerHidden = 4,
    Animating = 5,
    OwnerRestored = 6,
    Disposed = 7,
    Aborted = 8,
}

public enum AbortReason
{
    None = 0,
    UserEscapeKey = 1,
    OwnerLostFocus = 2,
    DisplayOrDpiChanged = 3,
    SessionLockedOrUac = 4,
    WatchdogExpired = 5,
    PlatformException = 6,
    SecurityPolicyViolation = 7,
}

/// <summary>
/// Platform abstraction for hosting the transparent 3D overlay.
/// Deliberately omits any method to close the owner window (ANIM-14).
/// </summary>
public interface IStagePlatformHost
{
    StageSnapshotBuffer CaptureInProcessOwnerVisual(PreflightContext context, long maxPixelBufferBytes);
    void CreateAndPresentOverlay(RectI stageBounds, OverlayExStyleFlags exStyle, WindowDisplayAffinity affinity, StageSnapshotBuffer redactedSnapshot);
    void WaitForNextDwmFrame();
    void HideOwnerWindow(nint ownerHwnd);
    void RenderStageFrame(StageFramePlan framePlan);
    void RestoreOwnerWindow(nint ownerHwnd);
    void DestroyOverlay();
}

public sealed record AnimationRunSummary(
    OverlayLifecycleState FinalState,
    AbortReason AbortReason,
    string Detail,
    int FramesRendered,
    bool OwnerRestoreCalled,
    bool OverlayDestroyCalled,
    bool SnapshotZeroWiped);

/// <summary>
/// Fail-safe state machine guaranteeing atomic hide/restore, single re-entrancy,
/// watchdog termination, and deterministic pixel-buffer zero-wiping on every exit path.
/// </summary>
public sealed class OverlayLifecycleStateMachine
{
    private readonly StageSecurityPolicy _policy;
    private readonly Anamorphic3DPlanner _planner;
    private readonly object _gate = new();
    private bool _isRunning;
    private volatile AbortReason _pendingAbort;

    public OverlayLifecycleState CurrentState { get; private set; } = OverlayLifecycleState.Idle;

    public OverlayLifecycleStateMachine(StageSecurityPolicy? policy = null, AnamorphicCameraConfig? camera = null)
    {
        _policy = policy ?? StageSecurityPolicy.Default;
        _planner = new Anamorphic3DPlanner(_policy, camera);
    }

    public void RequestAbort(AbortReason reason)
    {
        if (reason != AbortReason.None)
        {
            _pendingAbort = reason;
        }
    }

    public AnimationRunSummary Run(
        IStagePlatformHost host,
        PreflightContext context,
        IReadOnlyList<UiSliceDescriptor> slices,
        IReadOnlyList<SensitiveRegionDescriptor> sensitiveRegions,
        StageAnimationMode mode,
        int totalDurationMs,
        IReadOnlyList<int> frameTimestampsMs)
    {
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(slices);
        ArgumentNullException.ThrowIfNull(sensitiveRegions);
        ArgumentNullException.ThrowIfNull(frameTimestampsMs);

        lock (_gate)
        {
            if (_isRunning)
            {
                return new AnimationRunSummary(
                    OverlayLifecycleState.Aborted,
                    AbortReason.SecurityPolicyViolation,
                    "Concurrent stage animation rejected (re-entrancy lock).",
                    0, false, false, true);
            }

            _isRunning = true;
            _pendingAbort = AbortReason.None;
            CurrentState = OverlayLifecycleState.Idle;
        }

        StageSnapshotBuffer? snapshot = null;
        bool overlayCreated = false;
        bool ownerHidden = false;
        bool ownerRestored = false;
        bool overlayDestroyed = false;
        int framesRendered = 0;
        AbortReason abortReason = AbortReason.None;
        string detail = "Completed cleanly.";

        try
        {
            PolicyValidationResult preflight = _policy.ValidatePreflight(context, slices);
            if (!preflight.IsAllowed)
            {
                CurrentState = OverlayLifecycleState.Aborted;
                abortReason = preflight.Outcome == ValidationOutcome.DeniedBySecurityPolicy
                    ? AbortReason.SecurityPolicyViolation
                    : AbortReason.None;
                detail = $"{preflight.RuleId}: {preflight.Reason}";
                return new AnimationRunSummary(
                    CurrentState, abortReason, detail, 0, false, false, true);
            }

            if (totalDurationMs <= 0 || totalDurationMs > _policy.MaxDurationMs)
            {
                CurrentState = OverlayLifecycleState.Aborted;
                return new AnimationRunSummary(
                    CurrentState,
                    AbortReason.SecurityPolicyViolation,
                    $"ANIM-10: Requested duration {totalDurationMs}ms exceeds policy cap {_policy.MaxDurationMs}ms.",
                    0, false, false, true);
            }

            CurrentState = OverlayLifecycleState.PreFlightValidated;

            var clientRect = new RectI(0, 0, context.OwnerScreenBounds.Width, context.OwnerScreenBounds.Height);
            RedactionPlan redactionPlan = SensitiveRegionRedactor.BuildPlan(
                clientRect,
                sensitiveRegions,
                _policy.RedactionPaddingPx);

            if (!redactionPlan.IsSafeToCapture)
            {
                CurrentState = OverlayLifecycleState.Aborted;
                return new AnimationRunSummary(
                    CurrentState,
                    AbortReason.SecurityPolicyViolation,
                    redactionPlan.Reason,
                    0, false, false, true);
            }

            snapshot = host.CaptureInProcessOwnerVisual(context, _policy.MaxPixelBufferBytes);
            SensitiveRegionRedactor.ApplyToSnapshot(snapshot, redactionPlan);
            CurrentState = OverlayLifecycleState.CapturedAndRedacted;

            RectI stageBounds = _planner.ComputeClampedStageRect(context.OwnerScreenBounds, context.MonitorWorkArea);
            host.CreateAndPresentOverlay(
                stageBounds,
                context.PlannedOverlayStyle,
                context.PlannedStageDisplayAffinity,
                snapshot);
            overlayCreated = true;
            CurrentState = OverlayLifecycleState.OverlayPresented;

            // Present the 1:1 replica for one DWM frame before hiding the owner (zero flicker).
            host.WaitForNextDwmFrame();

            if (_pendingAbort != AbortReason.None)
            {
                abortReason = _pendingAbort;
                CurrentState = OverlayLifecycleState.Aborted;
                detail = $"Aborted prior to owner hide: {abortReason}.";
            }
            else
            {
                host.HideOwnerWindow(context.OwnerWindowHandle);
                ownerHidden = true;
                CurrentState = OverlayLifecycleState.OwnerHidden;

                CurrentState = OverlayLifecycleState.Animating;
                foreach (int timestampMs in frameTimestampsMs)
                {
                    if (_pendingAbort != AbortReason.None)
                    {
                        abortReason = _pendingAbort;
                        CurrentState = OverlayLifecycleState.Aborted;
                        detail = $"Aborted cleanly mid-animation: {abortReason}.";
                        break;
                    }

                    if (timestampMs > _policy.WatchdogTimeoutMs)
                    {
                        abortReason = AbortReason.WatchdogExpired;
                        CurrentState = OverlayLifecycleState.Aborted;
                        detail = $"ANIM-10: Watchdog exceeded ({timestampMs}ms > {_policy.WatchdogTimeoutMs}ms); forcing restore.";
                        break;
                    }

                    StageFramePlan frame = _planner.EvaluateFrame(
                        timestampMs,
                        totalDurationMs,
                        mode,
                        context.OwnerScreenBounds,
                        context.MonitorWorkArea,
                        slices);

                    host.RenderStageFrame(frame);
                    framesRendered++;
                }
            }
        }
        catch (Exception ex)
        {
            abortReason = AbortReason.PlatformException;
            CurrentState = OverlayLifecycleState.Aborted;
            detail = $"Platform error forced fail-safe restore: {ex.GetType().Name}.";
        }
        finally
        {
            // Step 1: ALWAYS restore owner BEFORE destroying overlay (atomic zero-flicker recovery).
            if (ownerHidden && !ownerRestored)
            {
                try
                {
                    host.RestoreOwnerWindow(context.OwnerWindowHandle);
                    ownerRestored = true;
                    if (abortReason == AbortReason.None)
                    {
                        CurrentState = OverlayLifecycleState.OwnerRestored;
                    }
                }
                catch
                {
                    // Last-ditch retry so owner window cannot stay invisible.
                    try
                    {
                        host.RestoreOwnerWindow(context.OwnerWindowHandle);
                        ownerRestored = true;
                    }
                    catch
                    {
                        ownerRestored = false;
                    }
                }
            }

            // Step 2: Synchronize one frame when healthy so owner paints before overlay disappears.
            if (ownerRestored && overlayCreated && abortReason == AbortReason.None)
            {
                try
                {
                    host.WaitForNextDwmFrame();
                }
                catch
                {
                    // Ignore DWM flush errors during teardown.
                }
            }

            // Step 3: ALWAYS destroy overlay window.
            if (overlayCreated && !overlayDestroyed)
            {
                try
                {
                    host.DestroyOverlay();
                    overlayDestroyed = true;
                }
                catch
                {
                    overlayDestroyed = false;
                }
            }

            // Step 4: ALWAYS zero-wipe pixel buffer memory.
            snapshot?.Dispose();

            if (abortReason == AbortReason.None && CurrentState == OverlayLifecycleState.OwnerRestored)
            {
                CurrentState = OverlayLifecycleState.Disposed;
            }

            lock (_gate)
            {
                _isRunning = false;
            }
        }

        return new AnimationRunSummary(
            CurrentState,
            abortReason,
            detail,
            framesRendered,
            ownerRestored,
            overlayDestroyed,
            SnapshotZeroWiped: snapshot is null || snapshot.IsDisposed);
    }
}

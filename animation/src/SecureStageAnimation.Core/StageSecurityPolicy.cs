using System;
using System.Collections.Generic;

namespace SecureStageAnimation.Core;

/// <summary>
/// Subset of Win32 WS_EX_* extended window styles relevant to overlay security invariants.
/// </summary>
[Flags]
public enum OverlayExStyleFlags : uint
{
    None = 0,
    TopMost = 0x00000008,
    Transparent = 0x00000020,
    ToolWindow = 0x00000080,
    Layered = 0x00080000,
    NoRedirectionBitmap = 0x00200000,
    NoActivate = 0x08000000,
}

/// <summary>
/// Windows Display Affinity values (WDA_*) enforced across owner and stage windows.
/// </summary>
public enum WindowDisplayAffinity : uint
{
    None = 0x00000000,
    Monitor = 0x00000001,
    ExcludeFromCapture = 0x00000011,
}

/// <summary>
/// Immutable, fail-closed security policy governing 3D transparent stage animations.
/// </summary>
public sealed record StageSecurityPolicy
{
    public const int HardMaxDurationMs = 2000;
    public const int HardMaxWatchdogMs = 2500;
    public const int HardMaxStageWidth = 4096;
    public const int HardMaxStageHeight = 2160;
    public const long HardMaxPixelBufferBytes = 64L * 1024 * 1024;
    public const int HardMaxSliceCount = 32;
    public const int HardMaxStagePaddingPx = 220;

    public int MaxDurationMs { get; init; } = 950;
    public int WatchdogTimeoutMs { get; init; } = 1500;
    public int MaxStageWidth { get; init; } = 3840;
    public int MaxStageHeight { get; init; } = 2160;
    public long MaxPixelBufferBytes { get; init; } = 48L * 1024 * 1024;
    public int MaxSliceCount { get; init; } = 24;
    public int StagePaddingPx { get; init; } = 160;
    public int RedactionPaddingPx { get; init; } = 2;
    public bool AllowTransientTopMost { get; init; }
    public bool RequireAbortOnFocusLoss { get; init; } = true;
    public bool RespectReducedMotion { get; init; } = true;
    public bool SkipOnRemoteSession { get; init; } = true;
    public bool SkipOnSoftwareRenderer { get; init; } = true;

    public static StageSecurityPolicy Default { get; } = new();

    public PolicyValidationResult ValidateSelf()
    {
        if (MaxDurationMs <= 0 || MaxDurationMs > HardMaxDurationMs)
        {
            return PolicyValidationResult.Deny("ANIM-10", $"MaxDurationMs must be in [1, {HardMaxDurationMs}].");
        }

        if (WatchdogTimeoutMs < MaxDurationMs || WatchdogTimeoutMs > HardMaxWatchdogMs)
        {
            return PolicyValidationResult.Deny("ANIM-10", $"WatchdogTimeoutMs must be in [MaxDurationMs, {HardMaxWatchdogMs}].");
        }

        if (MaxStageWidth <= 0 || MaxStageWidth > HardMaxStageWidth || MaxStageHeight <= 0 || MaxStageHeight > HardMaxStageHeight)
        {
            return PolicyValidationResult.Deny("ANIM-11", $"Stage max dimensions cannot exceed {HardMaxStageWidth}x{HardMaxStageHeight}.");
        }

        if (MaxPixelBufferBytes <= 0 || MaxPixelBufferBytes > HardMaxPixelBufferBytes)
        {
            return PolicyValidationResult.Deny("ANIM-11", $"Pixel buffer cap cannot exceed {HardMaxPixelBufferBytes} bytes.");
        }

        if (MaxSliceCount <= 0 || MaxSliceCount > HardMaxSliceCount)
        {
            return PolicyValidationResult.Deny("ANIM-11", $"MaxSliceCount must be in [1, {HardMaxSliceCount}].");
        }

        if (StagePaddingPx < 0 || StagePaddingPx > HardMaxStagePaddingPx)
        {
            return PolicyValidationResult.Deny("ANIM-11", $"StagePaddingPx must be in [0, {HardMaxStagePaddingPx}].");
        }

        if (RedactionPaddingPx < 0 || RedactionPaddingPx > 32)
        {
            return PolicyValidationResult.Deny("ANIM-12", "RedactionPaddingPx must be in [0, 32].");
        }

        if (AllowTransientTopMost && !RequireAbortOnFocusLoss)
        {
            return PolicyValidationResult.Deny("ANIM-03", "Transient TOPMOST is forbidden unless RequireAbortOnFocusLoss is true.");
        }

        return PolicyValidationResult.Allow();
    }

    public PolicyValidationResult ValidateOverlayExStyle(OverlayExStyleFlags flags)
    {
        if (!flags.HasFlag(OverlayExStyleFlags.Transparent))
        {
            return PolicyValidationResult.Deny("ANIM-02", "Overlay must set WS_EX_TRANSPARENT to guarantee click-through.");
        }

        if (!flags.HasFlag(OverlayExStyleFlags.NoActivate))
        {
            return PolicyValidationResult.Deny("ANIM-02", "Overlay must set WS_EX_NOACTIVATE to prevent focus theft.");
        }

        if (!flags.HasFlag(OverlayExStyleFlags.ToolWindow))
        {
            return PolicyValidationResult.Deny("ANIM-02", "Overlay must set WS_EX_TOOLWINDOW so it does not pollute Alt-Tab or taskbar.");
        }

        bool hasCompositionOrLayered = flags.HasFlag(OverlayExStyleFlags.NoRedirectionBitmap)
            || flags.HasFlag(OverlayExStyleFlags.Layered);
        if (!hasCompositionOrLayered)
        {
            return PolicyValidationResult.Deny("ANIM-02", "Overlay must set WS_EX_NOREDIRECTIONBITMAP or WS_EX_LAYERED.");
        }

        if (flags.HasFlag(OverlayExStyleFlags.TopMost) && (!AllowTransientTopMost || !RequireAbortOnFocusLoss))
        {
            return PolicyValidationResult.Deny("ANIM-03", "WS_EX_TOPMOST is forbidden by security policy.");
        }

        return PolicyValidationResult.Allow();
    }

    public PolicyValidationResult ValidateDisplayAffinityParity(
        WindowDisplayAffinity ownerAffinity,
        WindowDisplayAffinity stageAffinity)
    {
        if (ownerAffinity != stageAffinity)
        {
            return PolicyValidationResult.Deny(
                "ANIM-13",
                $"Stage display affinity ({stageAffinity}) must match owner display affinity ({ownerAffinity}).");
        }

        return PolicyValidationResult.Allow();
    }

    public PolicyValidationResult ValidatePreflight(PreflightContext context, IReadOnlyList<UiSliceDescriptor> slices)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(slices);

        PolicyValidationResult selfResult = ValidateSelf();
        if (!selfResult.IsAllowed)
        {
            return selfResult;
        }

        if (RespectReducedMotion && context.ReducedMotionEnabled)
        {
            return PolicyValidationResult.Skip("UX-REDUCED-MOTION", "Skipped because OS reduced-motion preference is active.");
        }

        if (SkipOnRemoteSession && context.IsRemoteSession)
        {
            return PolicyValidationResult.Skip("UX-RDP", "Skipped in remote desktop session.");
        }

        if (SkipOnSoftwareRenderer && context.IsSoftwareRenderer)
        {
            return PolicyValidationResult.Skip("UX-SW-RENDERER", "Skipped on software renderer (WARP).");
        }

        if (context.OwnerWindowHandle == nint.Zero)
        {
            return PolicyValidationResult.Deny("ANIM-01", "Owner window handle cannot be zero.");
        }

        if (context.CurrentProcessId <= 0 || context.OwnerProcessId != context.CurrentProcessId)
        {
            return PolicyValidationResult.Deny("ANIM-01", "Cross-process window capture or hiding is strictly forbidden.");
        }

        if (context.IsOwnerMinimized)
        {
            return PolicyValidationResult.Skip("UX-MINIMIZED", "Skipped because owner window is minimized.");
        }

        if (!context.OwnerScreenBounds.IsPositiveArea || !context.MonitorWorkArea.IsPositiveArea)
        {
            return PolicyValidationResult.Deny("ANIM-11", "Owner bounds and monitor work area must have positive area.");
        }

        RectI clampedOwner = context.OwnerScreenBounds.ClampTo(context.MonitorWorkArea);
        if (!clampedOwner.IsPositiveArea)
        {
            return PolicyValidationResult.Deny("ANIM-11", "Owner window is outside its reported monitor work area.");
        }

        RectI stageRect = context.OwnerScreenBounds.ExpandAndClamp(StagePaddingPx, context.MonitorWorkArea);
        if (stageRect.Width > MaxStageWidth || stageRect.Height > MaxStageHeight)
        {
            return PolicyValidationResult.Deny(
                "ANIM-11",
                $"Clamped stage size {stageRect.Width}x{stageRect.Height} exceeds policy max {MaxStageWidth}x{MaxStageHeight}.");
        }

        if (!context.OwnerScreenBounds.TryComputeRgbaByteCount(out long ownerBytes) || ownerBytes > MaxPixelBufferBytes)
        {
            return PolicyValidationResult.Deny("ANIM-11", "Owner snapshot exceeds maximum pixel buffer budget.");
        }

        if (!stageRect.TryComputeRgbaByteCount(out long stageBytes) || stageBytes > MaxPixelBufferBytes)
        {
            return PolicyValidationResult.Deny("ANIM-11", "Stage surface exceeds maximum pixel buffer budget.");
        }

        if (slices.Count == 0 || slices.Count > MaxSliceCount)
        {
            return PolicyValidationResult.Deny("ANIM-11", $"Slice count ({slices.Count}) must be in [1, {MaxSliceCount}].");
        }

        var clientArea = new RectI(0, 0, context.OwnerScreenBounds.Width, context.OwnerScreenBounds.Height);
        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (UiSliceDescriptor slice in slices)
        {
            if (string.IsNullOrWhiteSpace(slice.Id) || !seenIds.Add(slice.Id))
            {
                return PolicyValidationResult.Deny("ANIM-11", "Every UI slice must have a non-empty unique identifier.");
            }

            if (!clientArea.Contains(slice.ClientBounds))
            {
                return PolicyValidationResult.Deny("ANIM-11", $"Slice '{slice.Id}' falls outside owner client bounds.");
            }
        }

        PolicyValidationResult styleResult = ValidateOverlayExStyle(context.PlannedOverlayStyle);
        if (!styleResult.IsAllowed)
        {
            return styleResult;
        }

        return ValidateDisplayAffinityParity(context.OwnerDisplayAffinity, context.PlannedStageDisplayAffinity);
    }
}

public sealed record PreflightContext(
    nint OwnerWindowHandle,
    int CurrentProcessId,
    int OwnerProcessId,
    RectI OwnerScreenBounds,
    RectI MonitorWorkArea,
    OverlayExStyleFlags PlannedOverlayStyle,
    WindowDisplayAffinity OwnerDisplayAffinity,
    WindowDisplayAffinity PlannedStageDisplayAffinity,
    bool IsOwnerMinimized = false,
    bool ReducedMotionEnabled = false,
    bool IsRemoteSession = false,
    bool IsSoftwareRenderer = false);

public enum ValidationOutcome
{
    Allowed = 0,
    SkippedGracefully = 1,
    DeniedBySecurityPolicy = 2,
}

public sealed record PolicyValidationResult(ValidationOutcome Outcome, string RuleId, string Reason)
{
    public bool IsAllowed => Outcome == ValidationOutcome.Allowed;

    public static PolicyValidationResult Allow() =>
        new(ValidationOutcome.Allowed, "OK", "Passed all security and UX pre-flight checks.");

    public static PolicyValidationResult Skip(string ruleId, string reason) =>
        new(ValidationOutcome.SkippedGracefully, ruleId, reason);

    public static PolicyValidationResult Deny(string ruleId, string reason) =>
        new(ValidationOutcome.DeniedBySecurityPolicy, ruleId, reason);
}

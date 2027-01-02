using System;
using System.Collections.Generic;

namespace SecureStageAnimation.Core;

public sealed record RedactionPlan(
    bool IsSafeToCapture,
    string Reason,
    IReadOnlyList<RectI> MaskedRects)
{
    public static RedactionPlan Approved(IReadOnlyList<RectI> rects) =>
        new(true, "Sensitive regions validated for pre-capture redaction.", rects);

    public static RedactionPlan Rejected(string reason) =>
        new(false, reason, Array.Empty<RectI>());
}

/// <summary>
/// Fail-closed redaction gate that masks passwords, API keys, payments, PII, and untrusted webviews
/// before any snapshot is animated on a transparent overlay stage.
/// </summary>
public static class SensitiveRegionRedactor
{
    // Neutral opaque dark-slate BGRA mask tile matching frosted security cards.
    public const byte MaskB = 0x2B;
    public const byte MaskG = 0x1F;
    public const byte MaskR = 0x1B;
    public const byte MaskA = 0xFF;

    public static RedactionPlan BuildPlan(
        RectI ownerClientRect,
        IReadOnlyList<SensitiveRegionDescriptor> sensitiveRegions,
        int safetyPaddingPx)
    {
        ArgumentNullException.ThrowIfNull(sensitiveRegions);

        if (!ownerClientRect.IsPositiveArea)
        {
            return RedactionPlan.Rejected("Owner client area is invalid; refusing snapshot capture (ANIM-12).");
        }

        if (safetyPaddingPx < 0 || safetyPaddingPx > 32)
        {
            return RedactionPlan.Rejected("Redaction safety padding out of bounds [0, 32] (ANIM-12).");
        }

        var masks = new List<RectI>(sensitiveRegions.Count);
        foreach (SensitiveRegionDescriptor region in sensitiveRegions)
        {
            if (region.IsUnmeasurable)
            {
                return RedactionPlan.Rejected(
                    $"Sensitive control '{region.ControlId}' ({region.Kind}) could not be measured; fail-closed abort (ANIM-12).");
            }

            if (!region.ClientBounds.IsPositiveArea)
            {
                return RedactionPlan.Rejected(
                    $"Sensitive control '{region.ControlId}' ({region.Kind}) has non-positive bounds; fail-closed abort (ANIM-12).");
            }

            RectI expanded = region.ClientBounds.ExpandAndClamp(safetyPaddingPx, ownerClientRect);
            if (!expanded.IsPositiveArea)
            {
                return RedactionPlan.Rejected(
                    $"Sensitive control '{region.ControlId}' ({region.Kind}) falls outside client area; fail-closed abort (ANIM-12).");
            }

            masks.Add(expanded);
        }

        return RedactionPlan.Approved(masks);
    }

    public static void ApplyToSnapshot(StageSnapshotBuffer buffer, RedactionPlan plan)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        ArgumentNullException.ThrowIfNull(plan);

        if (!plan.IsSafeToCapture)
        {
            throw new InvalidOperationException($"Cannot apply rejected redaction plan: {plan.Reason}");
        }

        foreach (RectI rect in plan.MaskedRects)
        {
            buffer.FillRectBgra(rect, MaskB, MaskG, MaskR, MaskA);
        }

        buffer.WasRedacted = true;
    }
}

using System;
using System.Collections.Generic;
using System.Numerics;

namespace SecureStageAnimation.Core;

public enum StageAnimationMode
{
    InitialAssembly = 0,
    ExplodeAndReassemble = 1,
}

public enum AnimationPhase
{
    HandoffHold = 0,
    DepthRecess = 1,
    FrameBreakPop = 2,
    StaggeredAssembly = 3,
    AtomicLock = 4,
}

public sealed record AnamorphicCameraConfig(
    float FocalDepthPx = 1050f,
    float SpringAngularFrequency = 15.5f,
    float SpringDampingRatio = 0.78f,
    float MaxPopOutZPx = 160f)
{
    public void Validate()
    {
        if (!float.IsFinite(FocalDepthPx) || FocalDepthPx < 450f || FocalDepthPx > 3000f)
        {
            throw new ArgumentOutOfRangeException(nameof(FocalDepthPx), "FocalDepthPx must be finite in [450, 3000].");
        }

        if (!float.IsFinite(SpringAngularFrequency) || SpringAngularFrequency < 4f || SpringAngularFrequency > 40f)
        {
            throw new ArgumentOutOfRangeException(nameof(SpringAngularFrequency), "SpringAngularFrequency must be finite in [4, 40].");
        }

        if (!float.IsFinite(SpringDampingRatio) || SpringDampingRatio < 0.45f || SpringDampingRatio >= 0.99f)
        {
            throw new ArgumentOutOfRangeException(nameof(SpringDampingRatio), "SpringDampingRatio must be finite in [0.45, 0.99).");
        }

        if (!float.IsFinite(MaxPopOutZPx) || MaxPopOutZPx < 20f || MaxPopOutZPx > 220f)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxPopOutZPx), "MaxPopOutZPx must be finite in [20, 220].");
        }
    }
}

public sealed record SlicePose3D(
    string SliceId,
    SliceRole Role,
    RectI TargetRectInStage,
    float OffsetX,
    float OffsetY,
    float OffsetZ,
    float RotateXDeg,
    float RotateYDeg,
    float Scale,
    float Opacity,
    float ShadowOffsetX,
    float ShadowOffsetY,
    float ShadowBlurPx,
    float ShadowOpacity,
    float SeamGlowIntensity,
    bool BreaksOwnerFrame,
    Matrix4x4 TransformMatrix);

public sealed record StageFramePlan(
    int ElapsedMs,
    int TotalDurationMs,
    AnimationPhase Phase,
    RectI StageScreenBounds,
    RectI OwnerRectInStage,
    float RecessedBoxDepthOpacity,
    float ReferenceFrameGlowOpacity,
    IReadOnlyList<SlicePose3D> SlicePoses);

/// <summary>
/// Pure-math choreography engine for Shinsegae-style anamorphic 3D frame-breaking
/// and piece-by-piece menu assembly. Produces deterministic, finite 4x4 matrices.
/// </summary>
public sealed class Anamorphic3DPlanner
{
    private readonly StageSecurityPolicy _policy;
    private readonly AnamorphicCameraConfig _camera;

    public Anamorphic3DPlanner(StageSecurityPolicy? policy = null, AnamorphicCameraConfig? camera = null)
    {
        _policy = policy ?? StageSecurityPolicy.Default;
        PolicyValidationResult policyCheck = _policy.ValidateSelf();
        if (!policyCheck.IsAllowed)
        {
            throw new ArgumentException(policyCheck.Reason, nameof(policy));
        }

        _camera = camera ?? new AnamorphicCameraConfig();
        _camera.Validate();
    }

    public RectI ComputeClampedStageRect(RectI ownerScreenBounds, RectI monitorWorkArea)
    {
        return ownerScreenBounds.ExpandAndClamp(_policy.StagePaddingPx, monitorWorkArea);
    }

    public StageFramePlan EvaluateFrame(
        int elapsedMs,
        int totalDurationMs,
        StageAnimationMode mode,
        RectI ownerScreenBounds,
        RectI monitorWorkArea,
        IReadOnlyList<UiSliceDescriptor> slices)
    {
        ArgumentNullException.ThrowIfNull(slices);

        if (totalDurationMs <= 0 || totalDurationMs > _policy.MaxDurationMs)
        {
            throw new ArgumentOutOfRangeException(nameof(totalDurationMs), $"Total duration must be in [1, {_policy.MaxDurationMs}].");
        }

        int clampedElapsed = Math.Clamp(elapsedMs, 0, totalDurationMs);
        RectI stageRect = ComputeClampedStageRect(ownerScreenBounds, monitorWorkArea);
        var ownerInStage = new RectI(
            ownerScreenBounds.X - stageRect.X,
            ownerScreenBounds.Y - stageRect.Y,
            ownerScreenBounds.Width,
            ownerScreenBounds.Height);

        float progress = (float)clampedElapsed / totalDurationMs;
        AnimationPhase phase = ClassifyPhase(progress);

        float recessOpacity = ComputeRecessOpacity(progress);
        float rimGlowOpacity = ComputeReferenceRimOpacity(progress);

        var poses = new List<SlicePose3D>(slices.Count);
        int maxOrder = 0;
        foreach (UiSliceDescriptor s in slices)
        {
            if (s.OrderIndex > maxOrder)
            {
                maxOrder = s.OrderIndex;
            }
        }

        foreach (UiSliceDescriptor slice in slices)
        {
            poses.Add(EvaluateSlice(slice, maxOrder, progress, mode, ownerInStage));
        }

        return new StageFramePlan(
            clampedElapsed,
            totalDurationMs,
            phase,
            stageRect,
            ownerInStage,
            recessOpacity,
            rimGlowOpacity,
            poses);
    }

    private SlicePose3D EvaluateSlice(
        UiSliceDescriptor slice,
        int maxOrder,
        float globalProgress,
        StageAnimationMode mode,
        RectI ownerInStage)
    {
        var targetInStage = new RectI(
            ownerInStage.X + slice.ClientBounds.X,
            ownerInStage.Y + slice.ClientBounds.Y,
            slice.ClientBounds.Width,
            slice.ClientBounds.Height);

        // Exact atomic lock at completion (and initial hold frame in ExplodeAndReassemble mode).
        if (globalProgress >= 0.96f || (mode == StageAnimationMode.ExplodeAndReassemble && globalProgress <= 0.08f))
        {
            return new SlicePose3D(
                slice.Id,
                slice.Role,
                targetInStage,
                0f, 0f, 0f,
                0f, 0f,
                1f, 1f,
                0f, 0f, 0f, 0f,
                SeamGlowIntensity: globalProgress >= 0.96f ? 0f : 0.15f,
                BreaksOwnerFrame: false,
                TransformMatrix: Matrix4x4.Identity);
        }

        (float startX, float startY, float startZ, float popZ, float startRotX, float startRotY) = GetRoleTrajectory(slice.Role, slice.OrderIndex);

        float clampedPopZ = Math.Clamp(popZ, -_camera.MaxPopOutZPx, _camera.MaxPopOutZPx);
        float staggerSpan = 0.34f;
        float normOrder = maxOrder > 0 ? Math.Clamp((float)slice.OrderIndex / maxOrder, 0f, 1f) : 0f;

        float offsetX;
        float offsetY;
        float offsetZ;
        float rotX;
        float rotY;
        float scale;
        float opacity;
        float seamGlow = 0f;

        if (mode == StageAnimationMode.ExplodeAndReassemble && globalProgress < 0.28f)
        {
            // Break out of the 1:1 replica into 3D space (0.08 -> 0.28).
            float explodeT = Math.Clamp((globalProgress - 0.08f) / 0.20f, 0f, 1f);
            float easeOut = 1f - MathF.Pow(1f - explodeT, 3f);
            offsetX = startX * 0.72f * easeOut;
            offsetY = startY * 0.72f * easeOut;
            offsetZ = clampedPopZ * easeOut;
            rotX = startRotX * easeOut;
            rotY = startRotY * easeOut;
            scale = 1f + (offsetZ / _camera.FocalDepthPx) * 0.18f;
            opacity = 1f;
        }
        else
        {
            float assemblyStart = mode == StageAnimationMode.ExplodeAndReassemble ? 0.28f : 0.08f;
            float delay = assemblyStart + (normOrder * staggerSpan);
            float pieceWindow = Math.Max(0.24f, 0.95f - delay);
            float u = Math.Clamp((globalProgress - delay) / pieceWindow, 0f, 1f);

            float spring = EvaluateDampedSpring(u);
            float remaining = 1f - spring;

            // Anamorphic frame-break bell curve: peaks in +Z during mid-flight, settles cleanly to 0.
            float popArc = MathF.Sin(u * MathF.PI) * MathF.Pow(1f - u, 0.55f);

            offsetX = startX * remaining;
            offsetY = startY * remaining;
            offsetZ = Math.Clamp((startZ * remaining) + (clampedPopZ * popArc), -_camera.MaxPopOutZPx, _camera.MaxPopOutZPx);
            rotX = startRotX * remaining;
            rotY = startRotY * remaining;
            scale = Math.Clamp(1f + (offsetZ / _camera.FocalDepthPx) * 0.20f, 0.80f, 1.25f);
            opacity = mode == StageAnimationMode.ExplodeAndReassemble
                ? 1f
                : Math.Clamp(u * 2.8f, 0f, 1f);

            if (u >= 0.82f && u < 0.99f)
            {
                float pulseT = (u - 0.82f) / 0.17f;
                seamGlow = MathF.Sin(pulseT * MathF.PI) * 0.75f;
            }
        }

        float positiveZ = Math.Max(0f, offsetZ);
        float shadowOffsetX = positiveZ * 0.18f;
        float shadowOffsetY = positiveZ * 0.28f;
        float shadowBlur = positiveZ > 0.5f ? 4f + (positiveZ * 0.24f) : 0f;
        float shadowOpacity = positiveZ > 0.5f
            ? Math.Clamp(0.10f + ((positiveZ / _camera.MaxPopOutZPx) * 0.32f), 0f, 0.48f)
            : 0f;

        bool breaksFrame = positiveZ > 6f
            || targetInStage.X + offsetX < ownerInStage.X
            || targetInStage.Y + offsetY < ownerInStage.Y
            || targetInStage.Right + offsetX > ownerInStage.Right
            || targetInStage.Bottom + offsetY > ownerInStage.Bottom;

        Matrix4x4 matrix = BuildPerspectiveMatrix(offsetX, offsetY, offsetZ, rotX, rotY, scale);
        EnsureFinite(matrix);

        return new SlicePose3D(
            slice.Id,
            slice.Role,
            targetInStage,
            offsetX,
            offsetY,
            offsetZ,
            rotX,
            rotY,
            scale,
            opacity,
            shadowOffsetX,
            shadowOffsetY,
            shadowBlur,
            shadowOpacity,
            seamGlow,
            breaksFrame,
            matrix);
    }

    private float EvaluateDampedSpring(float u)
    {
        if (u <= 0f)
        {
            return 0f;
        }

        if (u >= 1f)
        {
            return 1f;
        }

        float zeta = _camera.SpringDampingRatio;
        float omega = _camera.SpringAngularFrequency;
        float omegaD = omega * MathF.Sqrt(1f - (zeta * zeta));
        float decay = MathF.Exp(-zeta * omega * u);
        float raw = 1f - (decay * (MathF.Cos(omegaD * u) + ((zeta / MathF.Sqrt(1f - (zeta * zeta))) * MathF.Sin(omegaD * u))));

        // Normalize tail smoothly so u=1 hits exact 1.0 without residual drift.
        float endDecay = MathF.Exp(-zeta * omega);
        float endRaw = 1f - (endDecay * (MathF.Cos(omegaD) + ((zeta / MathF.Sqrt(1f - (zeta * zeta))) * MathF.Sin(omegaD))));
        return Math.Clamp(raw / Math.Max(0.95f, endRaw), -0.15f, 1.15f);
    }

    private Matrix4x4 BuildPerspectiveMatrix(
        float offsetX,
        float offsetY,
        float offsetZ,
        float rotXDeg,
        float rotYDeg,
        float scale)
    {
        float radX = rotXDeg * (MathF.PI / 180f);
        float radY = rotYDeg * (MathF.PI / 180f);

        Matrix4x4 rot = Matrix4x4.CreateRotationY(radY) * Matrix4x4.CreateRotationX(radX);
        Matrix4x4 scl = Matrix4x4.CreateScale(scale, scale, 1f);
        Matrix4x4 trn = Matrix4x4.CreateTranslation(offsetX, offsetY, offsetZ);

        Matrix4x4 persp = Matrix4x4.Identity;
        persp.M34 = -1f / _camera.FocalDepthPx;

        return scl * rot * trn * persp;
    }

    private static (float StartX, float StartY, float StartZ, float PopZ, float RotX, float RotY) GetRoleTrajectory(
        SliceRole role,
        int orderIndex)
    {
        float sign = (orderIndex % 2 == 0) ? 1f : -1f;
        return role switch
        {
            SliceRole.WindowChrome => (0f, 18f, -120f, 20f, 6f, 0f),
            SliceRole.HeaderBar => (0f, -88f, 40f, 88f, -14f, 0f),
            SliceRole.NavigationItem => (-118f, -12f * (orderIndex % 3), 30f, 92f, 4f, 18f),
            SliceRole.ToolCard => (36f * sign, 42f, -140f, 128f, -10f, 11f * sign),
            SliceRole.WorkspaceCanvas => (0f, 24f, -65f, 18f, 3f, 0f),
            SliceRole.MascotEmblem => (56f, -92f, 60f, 152f, -12f, -16f),
            _ => (0f, 0f, -80f, 60f, 0f, 0f),
        };
    }

    private static AnimationPhase ClassifyPhase(float progress)
    {
        if (progress < 0.08f)
        {
            return AnimationPhase.HandoffHold;
        }

        if (progress < 0.22f)
        {
            return AnimationPhase.DepthRecess;
        }

        if (progress < 0.45f)
        {
            return AnimationPhase.FrameBreakPop;
        }

        if (progress < 0.88f)
        {
            return AnimationPhase.StaggeredAssembly;
        }

        return AnimationPhase.AtomicLock;
    }

    private static float ComputeRecessOpacity(float progress)
    {
        if (progress <= 0.06f || progress >= 0.94f)
        {
            return 0f;
        }

        if (progress < 0.20f)
        {
            return (progress - 0.06f) / 0.14f;
        }

        if (progress > 0.78f)
        {
            return (0.94f - progress) / 0.16f;
        }

        return 1f;
    }

    private static float ComputeReferenceRimOpacity(float progress)
    {
        if (progress <= 0.02f || progress >= 0.96f)
        {
            return 0f;
        }

        if (progress < 0.12f)
        {
            return (progress - 0.02f) / 0.10f;
        }

        if (progress > 0.84f)
        {
            return (0.96f - progress) / 0.12f;
        }

        return 0.92f;
    }

    private static void EnsureFinite(Matrix4x4 m)
    {
        if (!float.IsFinite(m.M11) || !float.IsFinite(m.M12) || !float.IsFinite(m.M13) || !float.IsFinite(m.M14)
            || !float.IsFinite(m.M21) || !float.IsFinite(m.M22) || !float.IsFinite(m.M23) || !float.IsFinite(m.M24)
            || !float.IsFinite(m.M31) || !float.IsFinite(m.M32) || !float.IsFinite(m.M33) || !float.IsFinite(m.M34)
            || !float.IsFinite(m.M41) || !float.IsFinite(m.M42) || !float.IsFinite(m.M43) || !float.IsFinite(m.M44))
        {
            throw new InvalidOperationException("Non-finite matrix element produced by 3D planner.");
        }
    }
}

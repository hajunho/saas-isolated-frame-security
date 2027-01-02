using System;
using System.Security.Cryptography;

namespace SecureStageAnimation.Core;

/// <summary>
/// Immutable integer rectangle in device or logical pixels with overflow-safe helpers.
/// </summary>
public readonly record struct RectI(int X, int Y, int Width, int Height)
{
    public int Right => checked(X + Width);
    public int Bottom => checked(Y + Height);
    public bool IsPositiveArea => Width > 0 && Height > 0;

    public bool TryComputeRgbaByteCount(out long byteCount)
    {
        byteCount = 0;
        if (Width <= 0 || Height <= 0)
        {
            return false;
        }

        try
        {
            long pixels = checked((long)Width * Height);
            byteCount = checked(pixels * 4L);
            return true;
        }
        catch (OverflowException)
        {
            byteCount = 0;
            return false;
        }
    }

    public bool Contains(RectI inner)
    {
        if (!IsPositiveArea || !inner.IsPositiveArea)
        {
            return false;
        }

        return inner.X >= X
            && inner.Y >= Y
            && inner.Right <= Right
            && inner.Bottom <= Bottom;
    }

    public RectI ClampTo(RectI bounds)
    {
        if (!bounds.IsPositiveArea)
        {
            return new RectI(0, 0, 0, 0);
        }

        int left = Math.Clamp(X, bounds.X, bounds.Right);
        int top = Math.Clamp(Y, bounds.Y, bounds.Bottom);
        int right = Math.Clamp(Right, left, bounds.Right);
        int bottom = Math.Clamp(Bottom, top, bounds.Bottom);
        return new RectI(left, top, right - left, bottom - top);
    }

    public RectI ExpandAndClamp(int padding, RectI bounds)
    {
        if (padding < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(padding), "Padding must be non-negative.");
        }

        if (!IsPositiveArea || !bounds.IsPositiveArea)
        {
            return new RectI(0, 0, 0, 0);
        }

        long left = Math.Max((long)bounds.X, (long)X - padding);
        long top = Math.Max((long)bounds.Y, (long)Y - padding);
        long right = Math.Min((long)bounds.Right, (long)Right + padding);
        long bottom = Math.Min((long)bounds.Bottom, (long)Bottom + padding);

        if (right <= left || bottom <= top)
        {
            return new RectI(0, 0, 0, 0);
        }

        return new RectI(
            checked((int)left),
            checked((int)top),
            checked((int)(right - left)),
            checked((int)(bottom - top)));
    }
}

/// <summary>
/// Semantic role of a UI slice used to drive choreographed 3D assembly paths.
/// </summary>
public enum SliceRole
{
    WindowChrome = 0,
    HeaderBar = 1,
    NavigationItem = 2,
    ToolCard = 3,
    WorkspaceCanvas = 4,
    MascotEmblem = 5,
}

/// <summary>
/// Sensitivity classification for UI controls that must be scrubbed before snapshot animation.
/// </summary>
public enum SensitivityKind
{
    Password = 0,
    ApiKeyOrSecret = 1,
    PaymentInput = 2,
    PersonalData = 3,
    UntrustedWebView = 4,
}

/// <summary>
/// Semantic UI region within the owner window's client coordinate space.
/// </summary>
public sealed record UiSliceDescriptor(
    string Id,
    SliceRole Role,
    RectI ClientBounds,
    int OrderIndex);

/// <summary>
/// Sensitive region within the owner window's client coordinate space that must be masked.
/// </summary>
public sealed record SensitiveRegionDescriptor(
    string ControlId,
    SensitivityKind Kind,
    RectI ClientBounds,
    bool IsUnmeasurable = false);

/// <summary>
/// Managed BGRA32 pixel buffer that guarantees zero-wipe scrubbing on disposal.
/// Never written to disk, clipboard, or telemetry.
/// </summary>
public sealed class StageSnapshotBuffer : IDisposable
{
    private byte[]? _bgraPixels;

    public int Width { get; }
    public int Height { get; }
    public bool IsDisposed { get; private set; }
    public bool WasRedacted { get; internal set; }

    public StageSnapshotBuffer(int width, int height, long maxByteBudget)
    {
        if (width <= 0 || height <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(width), "Snapshot dimensions must be positive.");
        }

        var rect = new RectI(0, 0, width, height);
        if (!rect.TryComputeRgbaByteCount(out long requiredBytes) || requiredBytes > maxByteBudget || requiredBytes > int.MaxValue)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maxByteBudget),
                $"Snapshot byte size ({requiredBytes}) exceeds allowed security budget ({maxByteBudget}).");
        }

        Width = width;
        Height = height;
        _bgraPixels = new byte[checked((int)requiredBytes)];
    }

    public Span<byte> GetWritableSpan()
    {
        ObjectDisposedException.ThrowIf(IsDisposed || _bgraPixels is null, this);
        return _bgraPixels.AsSpan();
    }

    public ReadOnlySpan<byte> GetReadOnlySpan()
    {
        ObjectDisposedException.ThrowIf(IsDisposed || _bgraPixels is null, this);
        return _bgraPixels.AsSpan();
    }

    public void FillRectBgra(RectI rect, byte b, byte g, byte r, byte a)
    {
        ObjectDisposedException.ThrowIf(IsDisposed || _bgraPixels is null, this);
        RectI clipped = rect.ClampTo(new RectI(0, 0, Width, Height));
        if (!clipped.IsPositiveArea)
        {
            return;
        }

        int stride = checked(Width * 4);
        for (int y = clipped.Y; y < clipped.Bottom; y++)
        {
            int rowOffset = checked(y * stride);
            for (int x = clipped.X; x < clipped.Right; x++)
            {
                int idx = checked(rowOffset + (x * 4));
                _bgraPixels[idx] = b;
                _bgraPixels[idx + 1] = g;
                _bgraPixels[idx + 2] = r;
                _bgraPixels[idx + 3] = a;
            }
        }
    }

    public void Dispose()
    {
        if (IsDisposed)
        {
            return;
        }

        if (_bgraPixels is not null)
        {
            CryptographicOperations.ZeroMemory(_bgraPixels);
            _bgraPixels = null;
        }

        IsDisposed = true;
    }
}

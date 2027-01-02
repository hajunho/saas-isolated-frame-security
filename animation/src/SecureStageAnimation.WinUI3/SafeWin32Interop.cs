using System;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using SecureStageAnimation.Core;

namespace SecureStageAnimation.WinUI3;

/// <summary>
/// Hardened Win32 P/Invoke wrapper restricted exclusively to System32 allowlisted DLLs
/// (user32.dll, dwmapi.dll, kernel32.dll) with zero unsafe blocks and zero screen-scraping APIs.
/// </summary>
public static class SafeWin32Interop
{
    public const int GwlExStyle = -20;
    public const uint LwaAlpha = 0x00000002;
    public const int SwHide = 0;
    public const int SwShowNoActivate = 4;
    public const int SmRemoteSession = 0x1000;
    public const uint SpiGetClientAreaAnimation = 0x1042;
    public const uint DwmwaExtendedFrameBounds = 9;
    public const uint MonitorDefaultToNearest = 0x00000002;

    /// <summary>
    /// Standard secure extended style for the DirectComposition transparent 3D stage overlay.
    /// Guarantees click-through, no focus theft, no taskbar/Alt-Tab pollution, and no GDI redirection surface.
    /// </summary>
    public static OverlayExStyleFlags RecommendedStageExStyle =>
        OverlayExStyleFlags.NoRedirectionBitmap
        | OverlayExStyleFlags.Transparent
        | OverlayExStyleFlags.NoActivate
        | OverlayExStyleFlags.ToolWindow;

    public static void EnsureWindows10OrLater()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041))
        {
            throw new PlatformNotSupportedException("WinUI 3 DirectComposition stage animation requires Windows 10 2004 (19041) or Windows 11.");
        }
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    public static int GetCurrentProcessIdSafe()
    {
        EnsureWindows10OrLater();
        return checked((int)NativeMethods.GetCurrentProcessId());
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    public static int GetWindowProcessIdSafe(nint hwnd)
    {
        EnsureWindows10OrLater();
        if (hwnd == nint.Zero)
        {
            return 0;
        }

        _ = NativeMethods.GetWindowThreadProcessId(hwnd, out uint processId);
        return checked((int)processId);
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    public static bool IsOwnedByCurrentProcess(nint hwnd)
    {
        if (hwnd == nint.Zero)
        {
            return false;
        }

        int currentPid = GetCurrentProcessIdSafe();
        int windowPid = GetWindowProcessIdSafe(hwnd);
        return currentPid > 0 && windowPid == currentPid;
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    public static bool IsRemoteDesktopSession()
    {
        EnsureWindows10OrLater();
        return NativeMethods.GetSystemMetrics(SmRemoteSession) != 0;
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    public static bool IsReducedMotionEnabled()
    {
        EnsureWindows10OrLater();
        bool animationsEnabled = true;
        bool ok = NativeMethods.SystemParametersInfoW(SpiGetClientAreaAnimation, 0, ref animationsEnabled, 0);
        return ok && !animationsEnabled;
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    public static bool IsWindowMinimized(nint hwnd)
    {
        EnsureWindows10OrLater();
        return hwnd != nint.Zero && NativeMethods.IsIconic(hwnd);
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    public static bool TryGetExtendedFrameBounds(nint ownerHwnd, out RectI bounds)
    {
        EnsureWindows10OrLater();
        bounds = default;
        if (!IsOwnedByCurrentProcess(ownerHwnd))
        {
            return false;
        }

        int hr = NativeMethods.DwmGetWindowAttribute(
            ownerHwnd,
            DwmwaExtendedFrameBounds,
            out NativeRect rect,
            Marshal.SizeOf<NativeRect>());

        if (hr != 0)
        {
            if (!NativeMethods.GetWindowRect(ownerHwnd, out rect))
            {
                return false;
            }
        }

        int width = rect.Right - rect.Left;
        int height = rect.Bottom - rect.Top;
        if (width <= 0 || height <= 0)
        {
            return false;
        }

        bounds = new RectI(rect.Left, rect.Top, width, height);
        return true;
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    public static bool TryGetOwnerMonitorWorkArea(nint ownerHwnd, out RectI workArea)
    {
        EnsureWindows10OrLater();
        workArea = default;
        if (!IsOwnedByCurrentProcess(ownerHwnd))
        {
            return false;
        }

        nint monitor = NativeMethods.MonitorFromWindow(ownerHwnd, MonitorDefaultToNearest);
        if (monitor == nint.Zero)
        {
            return false;
        }

        var info = new NativeMonitorInfo { Size = Marshal.SizeOf<NativeMonitorInfo>() };
        if (!NativeMethods.GetMonitorInfoW(monitor, ref info))
        {
            return false;
        }

        int width = info.WorkArea.Right - info.WorkArea.Left;
        int height = info.WorkArea.Bottom - info.WorkArea.Top;
        if (width <= 0 || height <= 0)
        {
            return false;
        }

        workArea = new RectI(info.WorkArea.Left, info.WorkArea.Top, width, height);
        return true;
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    public static WindowDisplayAffinity GetDisplayAffinitySafe(nint hwnd)
    {
        EnsureWindows10OrLater();
        if (!IsOwnedByCurrentProcess(hwnd))
        {
            throw new UnauthorizedAccessException("Cannot inspect display affinity of another process's window (ANIM-01).");
        }

        if (!NativeMethods.GetWindowDisplayAffinity(hwnd, out uint affinity))
        {
            return WindowDisplayAffinity.None;
        }

        return (WindowDisplayAffinity)affinity;
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    public static bool TrySetDisplayAffinitySafe(nint stageHwnd, WindowDisplayAffinity affinity)
    {
        EnsureWindows10OrLater();
        if (!IsOwnedByCurrentProcess(stageHwnd))
        {
            return false;
        }

        return NativeMethods.SetWindowDisplayAffinity(stageHwnd, (uint)affinity);
    }

    /// <summary>
    /// Temporarily hides the owner window via WS_EX_LAYERED alpha=0 without closing it (ANIM-14)
    /// and returns the original GWL_EXSTYLE so it can be restored cleanly.
    /// </summary>
    [SupportedOSPlatform("windows10.0.19041.0")]
    public static nint HideOwnerWithLayeredAlpha(nint ownerHwnd)
    {
        EnsureWindows10OrLater();
        if (!IsOwnedByCurrentProcess(ownerHwnd))
        {
            throw new UnauthorizedAccessException("Refusing to hide window not owned by current process (ANIM-01).");
        }

        nint originalExStyle = NativeMethods.GetWindowLongPtrW(ownerHwnd, GwlExStyle);
        nint layeredStyle = (nint)((ulong)originalExStyle | (uint)OverlayExStyleFlags.Layered);
        _ = NativeMethods.SetWindowLongPtrW(ownerHwnd, GwlExStyle, layeredStyle);
        if (!NativeMethods.SetLayeredWindowAttributes(ownerHwnd, 0, 0, LwaAlpha))
        {
            // Fallback to SW_HIDE if layered alpha fails on driver/window configuration.
            _ = NativeMethods.ShowWindow(ownerHwnd, SwHide);
        }

        return originalExStyle;
    }

    /// <summary>
    /// Restores the owner window visibility and original GWL_EXSTYLE idempotently.
    /// </summary>
    [SupportedOSPlatform("windows10.0.19041.0")]
    public static void RestoreOwnerWithLayeredAlpha(nint ownerHwnd, nint originalExStyle)
    {
        EnsureWindows10OrLater();
        if (!IsOwnedByCurrentProcess(ownerHwnd))
        {
            return;
        }

        _ = NativeMethods.SetLayeredWindowAttributes(ownerHwnd, 0, 255, LwaAlpha);
        _ = NativeMethods.SetWindowLongPtrW(ownerHwnd, GwlExStyle, originalExStyle);
        _ = NativeMethods.ShowWindow(ownerHwnd, SwShowNoActivate);
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    public static void FlushDwmFrame()
    {
        EnsureWindows10OrLater();
        _ = NativeMethods.DwmFlush();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeMonitorInfo
    {
        public int Size;
        public NativeRect MonitorArea;
        public NativeRect WorkArea;
        public uint Flags;
    }

    private static class NativeMethods
    {
        [DllImport("kernel32.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern uint GetCurrentProcessId();

        [DllImport("user32.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern int GetSystemMetrics(int nIndex);

        [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SystemParametersInfoW(uint uiAction, uint uiParam, [MarshalAs(UnmanagedType.Bool)] ref bool pvParam, uint fWinIni);

        [DllImport("user32.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool IsIconic(nint hWnd);

        [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetWindowRect(nint hWnd, out NativeRect lpRect);

        [DllImport("user32.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern nint MonitorFromWindow(nint hwnd, uint dwFlags);

        [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetMonitorInfoW(nint hMonitor, ref NativeMonitorInfo lpmi);

        [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetWindowDisplayAffinity(nint hWnd, out uint pdwAffinity);

        [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetWindowDisplayAffinity(nint hWnd, uint dwAffinity);

        [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern nint GetWindowLongPtrW(nint hWnd, int nIndex);

        [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern nint SetWindowLongPtrW(nint hWnd, int nIndex, nint dwNewLong);

        [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetLayeredWindowAttributes(nint hwnd, uint crKey, byte bAlpha, uint dwFlags);

        [DllImport("user32.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ShowWindow(nint hWnd, int nCmdShow);

        [DllImport("dwmapi.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern int DwmGetWindowAttribute(nint hwnd, uint dwAttribute, out NativeRect pvAttribute, int cbAttribute);

        [DllImport("dwmapi.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static extern int DwmFlush();
    }
}

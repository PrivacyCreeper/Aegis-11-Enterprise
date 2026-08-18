using System.Diagnostics;
using System.Runtime.InteropServices;

namespace AegisShared.Security;

/// <summary>
/// Provides Win32 message broadcasts to notify explorer.exe and top-level shell windows
/// to immediately re-read policy and environment configuration without requiring a reboot or sign-out.
/// </summary>
public static class ShellNotification
{
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr SendMessageTimeout(
        IntPtr hWnd,
        uint Msg,
        IntPtr wParam,
        string lParam,
        uint fuFlags,
        uint uTimeout,
        out IntPtr lpdwResult);

    private static readonly IntPtr HWND_BROADCAST = new IntPtr(0xFFFF);
    private const uint WM_SETTINGCHANGE = 0x001A;
    private const uint SMTO_ABORTIFHUNG = 0x0002;

    /// <summary>
    /// Broadcasts WM_SETTINGCHANGE ("Policy" and "Environment") to all top-level windows.
    /// </summary>
    public static void NotifyPolicyChange()
    {
        try
        {
            // 1. Tell all top-level windows (especially explorer.exe) to re-evaluate Group Policy cache
            SendMessageTimeout(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                IntPtr.Zero,
                "Policy",
                SMTO_ABORTIFHUNG,
                3000,
                out _);

            // 2. Broadcast generic environment and settings change
            SendMessageTimeout(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                IntPtr.Zero,
                "Environment",
                SMTO_ABORTIFHUNG,
                3000,
                out _);

            SendMessageTimeout(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                IntPtr.Zero,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Policies",
                SMTO_ABORTIFHUNG,
                3000,
                out _);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[ShellNotification] SendMessageTimeout error: {ex.Message}");
        }
    }

    /// <summary>
    /// Triggers a non-blocking background group policy refresh.
    /// </summary>
    public static void RefreshGroupPolicyAsync()
    {
        Task.Run(() =>
        {
            try
            {
                using var p = Process.Start(new ProcessStartInfo
                {
                    FileName = "gpupdate.exe",
                    Arguments = "/force /target:user",
                    CreateNoWindow = true,
                    UseShellExecute = false
                });
                p?.WaitForExit(8000);
            }
            catch { }
        });
    }
}

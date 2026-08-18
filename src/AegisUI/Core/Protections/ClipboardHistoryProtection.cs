using System.Diagnostics;
using System.Security;
using System.ServiceProcess;
using AegisShared.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class ClipboardHistoryProtection : IProtection
{
    private const string HkcuClipboardPath = @"Software\Microsoft\Clipboard";
    private const string PolicySystemPath = @"SOFTWARE\Policies\Microsoft\Windows\System";
    private const string HkcuPolicySystemPath = @"Software\Policies\Microsoft\Windows\System";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string SentinelVal = "ClipboardHardened";

    public string Id => "telemetry_clipboard_history";
    public string Name => "Disable Windows 11 Clipboard Cloud Sync & In-Memory History";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            // Direct registry reads without TrustedInstaller overhead
            int allowPolicy = -1;
            using (var key = Registry.LocalMachine.OpenSubKey(PolicySystemPath))
            {
                if (key?.GetValue("AllowClipboardHistory") is int val) allowPolicy = val;
            }

            int enableHkcu = 1;
            using (var key = Registry.CurrentUser.OpenSubKey(HkcuClipboardPath))
            {
                if (key?.GetValue("EnableClipboardHistory") is int val) enableHkcu = val;
            }

            bool isPolicyBlocked = allowPolicy == 0;
            bool isUserBlocked = enableHkcu == 0;
            bool isProtected = isPolicyBlocked || isUserBlocked;

            string details;
            if (isPolicyBlocked)
            {
                details = "Clipboard: Disabled via Group Policy (Win+V suppressed) ✓";
            }
            else if (isUserBlocked)
            {
                details = "Clipboard: Disabled via User Profile Setting (Win+V off)";
            }
            else
            {
                details = "Clipboard: History Enabled (Win+V active, storing copied items)";
            }

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking clipboard status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
                {
                    // Step 1: Backup and enforce Group Policy in HKLM
                    BackupManager.SaveValue(PolicySystemPath, "AllowClipboardHistory");
                    using (var polKey = Registry.LocalMachine.CreateSubKey(PolicySystemPath, writable: true))
                    {
                        polKey?.SetValue("AllowClipboardHistory", 0, RegistryValueKind.DWord);
                    }

                    // Step 2: Backup and disable clipboard history across all user hives
                    BackupManager.SaveHkcuValue(HkcuClipboardPath, "EnableClipboardHistory");
                    BackupManager.SaveHkcuValue(HkcuClipboardPath, "AllowClipboardHistory");

                    BackupManager.SetHkcuAcrossAllUsers(HkcuClipboardPath, "EnableClipboardHistory", 0, RegistryValueKind.DWord);
                    BackupManager.SetHkcuAcrossAllUsers(HkcuClipboardPath, "AllowClipboardHistory", 0, RegistryValueKind.DWord);

                    // Step 3: Write state sentinel
                    using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.SetValue(SentinelVal, 1, RegistryValueKind.DWord);
                    }

                    // Step 4: Broadcast WM_SETTINGCHANGE so Explorer drops its cached policy
                    ShellNotification.NotifyPolicyChange();

                    return ProtectionResult.Ok("Windows 11 clipboard history (Win+V) and cloud synchronization disabled.");
                });
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Failed disabling clipboard history: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
                {
                    // Step 1: ALWAYS unconditionally remove the Group Policy restriction from HKLM & HKCU
                    try
                    {
                        using var polKey = Registry.LocalMachine.OpenSubKey(PolicySystemPath, writable: true);
                        polKey?.DeleteValue("AllowClipboardHistory", throwOnMissingValue: false);
                    }
                    catch { }

                    try
                    {
                        BackupManager.DeleteHkcuAcrossAllUsers(HkcuPolicySystemPath, "AllowClipboardHistory");
                    }
                    catch { }

                    // Step 2: Restore user preferences or set to 1 (Enabled) across all user profiles
                    if (BackupManager.HasHkcuBackup(HkcuClipboardPath, "EnableClipboardHistory"))
                    {
                        BackupManager.RestoreHkcuValue(HkcuClipboardPath, "EnableClipboardHistory");
                    }
                    else
                    {
                        BackupManager.SetHkcuAcrossAllUsers(HkcuClipboardPath, "EnableClipboardHistory", 1, RegistryValueKind.DWord);
                    }

                    if (BackupManager.HasHkcuBackup(HkcuClipboardPath, "AllowClipboardHistory"))
                    {
                        BackupManager.RestoreHkcuValue(HkcuClipboardPath, "AllowClipboardHistory");
                    }
                    else
                    {
                        BackupManager.SetHkcuAcrossAllUsers(HkcuClipboardPath, "AllowClipboardHistory", 1, RegistryValueKind.DWord);
                    }

                    // Step 3: Ensure base Clipboard User Service (cbdhsvc) startup is set to 3 (Manual / Trigger-Start default)
                    try
                    {
                        using var svcKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\cbdhsvc", writable: true);
                        if (svcKey != null)
                        {
                            object? val = svcKey.GetValue("Start");
                            if (val is int sVal && sVal == 4)
                            {
                                svcKey.SetValue("Start", 3, RegistryValueKind.DWord);
                            }
                        }
                    }
                    catch { }

                    // Step 4: Restart active user session instances of cbdhsvc_* with proper lifecycle management
                    RestartUserClipboardServices();

                    // Step 5: Remove state sentinel
                    try
                    {
                        using var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true);
                        stateKey?.DeleteValue(SentinelVal, throwOnMissingValue: false);
                    }
                    catch { }

                    // Step 6: CRITICAL — Broadcast WM_SETTINGCHANGE to all windows so Explorer reloads policy and enables Win+V flyout
                    ShellNotification.NotifyPolicyChange();
                    ShellNotification.RefreshGroupPolicyAsync();

                    return ProtectionResult.Ok("Clipboard history (Win+V) re-enabled and restored to Windows defaults.");
                });
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Failed reverting clipboard history: {ex.Message}", ex);
            }
        });
    }

    private static void RestartUserClipboardServices()
    {
        try
        {
            var services = ServiceController.GetServices();
            foreach (var svc in services)
            {
                using (svc) // Dispose each ServiceController handle properly
                {
                    if (!svc.ServiceName.StartsWith("cbdhsvc_", StringComparison.OrdinalIgnoreCase))
                        continue;

                    try
                    {
                        svc.Refresh();
                        if (svc.Status == ServiceControllerStatus.Running)
                        {
                            svc.Stop();
                            try
                            {
                                svc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(5));
                            }
                            catch (System.ServiceProcess.TimeoutException)
                            {
                                continue;
                            }
                        }

                        svc.Refresh();
                        if (svc.Status == ServiceControllerStatus.Stopped)
                        {
                            svc.Start();
                            try
                            {
                                svc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(5));
                            }
                            catch { }
                        }
                    }
                    catch (Exception ex)
                    {
                        Debug.WriteLine($"[ClipboardHistoryProtection] Failed restarting service {svc.ServiceName}: {ex.Message}");
                    }
                }
            }
        }
        catch { }
    }
}

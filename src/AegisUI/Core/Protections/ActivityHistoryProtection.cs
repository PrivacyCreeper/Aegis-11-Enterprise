using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class ActivityHistoryProtection : IProtection
{
    private const string PolicySystemPath = @"SOFTWARE\Policies\Microsoft\Windows\System";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string SentinelVal = "ActivityHistoryHardened";

    public string Id => "telemetry_activity_history";
    public string Name => "Disable Windows Timeline, Activity Feed & User History Sync";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            int publishActivities = -1;
            int enableFeed = -1;
            int uploadActivities = -1;

            using (var key = Registry.LocalMachine.OpenSubKey(PolicySystemPath))
            {
                if (key?.GetValue("PublishUserActivities") is int p) publishActivities = p;
                if (key?.GetValue("EnableActivityFeed") is int f) enableFeed = f;
                if (key?.GetValue("UploadUserActivities") is int u) uploadActivities = u;
            }

            bool isProtected = publishActivities == 0 && enableFeed == 0 && uploadActivities == 0;
            string details = isProtected
                ? "Activity Feed: Disabled (no user activity history logged or uploaded) ✓"
                : "Activity Feed: Active (tracking user application usage & cloud sync)";

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking activity history status: {ex.Message}");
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
                    BackupManager.SaveValue(PolicySystemPath, "PublishUserActivities");
                    BackupManager.SaveValue(PolicySystemPath, "EnableActivityFeed");
                    BackupManager.SaveValue(PolicySystemPath, "UploadUserActivities");

                    using (var key = Registry.LocalMachine.CreateSubKey(PolicySystemPath, writable: true))
                    {
                        key?.SetValue("PublishUserActivities", 0, RegistryValueKind.DWord);
                        key?.SetValue("EnableActivityFeed", 0, RegistryValueKind.DWord);
                        key?.SetValue("UploadUserActivities", 0, RegistryValueKind.DWord);
                    }

                    using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.SetValue(SentinelVal, 1, RegistryValueKind.DWord);
                    }

                    return ProtectionResult.Ok("Windows Activity Feed and user telemetry history synchronization disabled.");
                });
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Failed disabling activity history: {ex.Message}", ex);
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
                    string[] values = { "PublishUserActivities", "EnableActivityFeed", "UploadUserActivities" };
                    foreach (var val in values)
                    {
                        if (BackupManager.GetBackupValue(PolicySystemPath, val) == null)
                        {
                            using var key = Registry.LocalMachine.OpenSubKey(PolicySystemPath, writable: true);
                            key?.DeleteValue(val, throwOnMissingValue: false);
                        }
                        else
                        {
                            BackupManager.RestoreValue(PolicySystemPath, val);
                        }
                    }

                    using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.DeleteValue(SentinelVal, throwOnMissingValue: false);
                    }

                    return ProtectionResult.Ok("Activity history policy settings restored to Windows defaults.");
                });
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Failed reverting activity history: {ex.Message}", ex);
            }
        });
    }
}

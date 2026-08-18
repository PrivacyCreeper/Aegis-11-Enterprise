using System.Security;
using System.ServiceProcess;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class WpadSmhnrProtection : IProtection
{
    private const string InternetSettingsHkcuPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string WpadHkcuPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad";
    private const string InternetSettingsPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string WinHttpAutoProxySvcRegPath = @"SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc";
    private const string DnsClientPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";

    public string Id => "network_wpad_smhnr";
    public string Name => "Disable WPAD Proxy Auto-Discovery & SMHNR";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            // Auto-heal WinHttpAutoProxySvc if disabled by older builds
            RepairWinHttpAutoProxySvc();

            // A) Check WPAD Registry Settings (HKCU)
            bool autoDetectDisabled = false;
            using (var key = Registry.CurrentUser.OpenSubKey(InternetSettingsHkcuPath))
            {
                autoDetectDisabled = key?.GetValue("AutoDetect") is int ad && ad == 0;
            }

            bool wpadOverrideSet = false;
            using (var key = Registry.CurrentUser.OpenSubKey(WpadHkcuPath))
            {
                wpadOverrideSet = key?.GetValue("WpadOverride") is int wo && wo == 1;
            }

            // B) Check WPAD Policy (HKLM)
            bool wpadPolicyDisabled = false;
            using (var key = Registry.LocalMachine.OpenSubKey(InternetSettingsPolicyPath))
            {
                wpadPolicyDisabled = key?.GetValue("DisableWpad") is int dw && dw == 1;
            }

            // C) Check SMHNR Devolution Policy (HKLM)
            bool smhnrDisabled = false;
            using (var key = Registry.LocalMachine.OpenSubKey(DnsClientPolicyPath))
            {
                smhnrDisabled = key?.GetValue("AppendToMultiLabelName") is int sm && sm == 0;
            }

            bool isProtected = autoDetectDisabled && wpadOverrideSet && smhnrDisabled;

            string details = $"WPAD: {(autoDetectDisabled && wpadOverrideSet ? "Blocked (AutoDetect=0, Override=1)" : "Default")} | " +
                             $"Policy: {(wpadPolicyDisabled ? "DisableWpad=1" : "Standard")} | " +
                             $"SMHNR Devolution: {(smhnrDisabled ? "Blocked (0)" : "Enabled")}";

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking WPAD/SMHNR status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                RepairWinHttpAutoProxySvc();

                var messages = new List<string>();

                // A) Disable WPAD in HKCU
                BackupManager.SaveHkcuValue(InternetSettingsHkcuPath, "AutoDetect");
                using (var key = Registry.CurrentUser.CreateSubKey(InternetSettingsHkcuPath, writable: true))
                {
                    key?.SetValue("AutoDetect", 0, RegistryValueKind.DWord);
                }

                BackupManager.SaveHkcuValue(WpadHkcuPath, "WpadOverride");
                using (var key = Registry.CurrentUser.CreateSubKey(WpadHkcuPath, writable: true))
                {
                    key?.SetValue("WpadOverride", 1, RegistryValueKind.DWord);
                }
                messages.Add("WPAD registry autodetect disabled & WpadOverride set to 1");

                // B) Set HKLM Group Policy DisableWpad = 1
                BackupManager.SaveValue(InternetSettingsPolicyPath, "DisableWpad");
                using (var key = Registry.LocalMachine.CreateSubKey(InternetSettingsPolicyPath, writable: true))
                {
                    key?.SetValue("DisableWpad", 1, RegistryValueKind.DWord);
                }
                messages.Add("DisableWpad policy enabled");

                // C) Disable SMHNR via Group Policy
                BackupManager.SaveValue(DnsClientPolicyPath, "AppendToMultiLabelName");
                using (var key = Registry.LocalMachine.CreateSubKey(DnsClientPolicyPath, writable: true))
                {
                    if (key == null)
                    {
                        return ProtectionResult.Fail($"Failed to open or create registry path: HKLM\\{DnsClientPolicyPath}");
                    }
                    key.SetValue("AppendToMultiLabelName", 0, RegistryValueKind.DWord);
                }
                messages.Add("SMHNR devolution disabled (AppendToMultiLabelName=0)");

                return ProtectionResult.Ok($"WPAD & SMHNR disabled via policy: {string.Join("; ", messages)}. (Service state preserved for Wi-Fi compatibility)");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying WPAD/SMHNR registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying WPAD/SMHNR protection: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                RepairWinHttpAutoProxySvc();

                var messages = new List<string>();

                // A) Revert HKCU WPAD settings
                RestoreOrDeleteHkcu(InternetSettingsHkcuPath, "AutoDetect");
                RestoreOrDeleteHkcu(WpadHkcuPath, "WpadOverride");
                messages.Add("WPAD HKCU settings restored");

                // B) Revert HKLM Policy
                var wpadPolBackup = BackupManager.GetBackupValue(InternetSettingsPolicyPath, "DisableWpad");
                if (wpadPolBackup == null)
                {
                    using var key = Registry.LocalMachine.OpenSubKey(InternetSettingsPolicyPath, writable: true);
                    key?.DeleteValue("DisableWpad", throwOnMissingValue: false);
                }
                else
                {
                    BackupManager.RestoreValue(InternetSettingsPolicyPath, "DisableWpad");
                }
                messages.Add("DisableWpad policy restored");

                // C) Revert SMHNR devolution
                var smhnrBackup = BackupManager.GetBackupValue(DnsClientPolicyPath, "AppendToMultiLabelName");
                if (smhnrBackup == null)
                {
                    using var key = Registry.LocalMachine.OpenSubKey(DnsClientPolicyPath, writable: true);
                    key?.DeleteValue("AppendToMultiLabelName", throwOnMissingValue: false);
                }
                else
                {
                    BackupManager.RestoreValue(DnsClientPolicyPath, "AppendToMultiLabelName");
                }
                messages.Add("SMHNR policy restored");

                return ProtectionResult.Ok($"WPAD & SMHNR reverted to Windows defaults: {string.Join("; ", messages)}.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting WPAD/SMHNR registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting WPAD/SMHNR protection: {ex.Message}", ex);
            }
        });
    }

    private static void RepairWinHttpAutoProxySvc()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(WinHttpAutoProxySvcRegPath, writable: true);
            if (key != null)
            {
                object? val = key.GetValue("Start");
                if (val is int sVal && sVal == 4)
                {
                    key.SetValue("Start", 3, RegistryValueKind.DWord); // 3 = Manual
                }
            }
        }
        catch { }
    }

    private static void RestoreOrDeleteHkcu(string path, string val)
    {
        var backup = BackupManager.GetHkcuBackupValue(path, val);
        if (backup == null)
        {
            using var key = Registry.CurrentUser.OpenSubKey(path, writable: true);
            key?.DeleteValue(val, throwOnMissingValue: false);
        }
        else
        {
            BackupManager.RestoreHkcuValue(path, val);
        }
    }
}

using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class SecurityUpdatesOnlyProtection : IProtection
{
    private const string WuPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
    private const string WuAuPolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string SecUpdatesSentinelVal = "SecurityUpdatesOnlyConfigured";

    public string Id => "talon_security_updates_only";
    public string Name => "Defer Feature Updates — Keep Security Patches Auto-Installing";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            int deferFeatures = 0;
            int deferQuality = 1;
            using (var key = Registry.LocalMachine.OpenSubKey(WuPolicyPath))
            {
                if (key?.GetValue("DeferFeatureUpdates") is int val) deferFeatures = val;
                if (key?.GetValue("DeferQualityUpdates") is int valQ) deferQuality = valQ;
            }

            int noAutoUpdate = 1;
            using (var key = Registry.LocalMachine.OpenSubKey(WuAuPolicyPath))
            {
                if (key?.GetValue("NoAutoUpdate") is int val) noAutoUpdate = val;
            }

            bool featureDeferred = (deferFeatures == 1);
            bool qualityOn = (deferQuality == 0);
            bool autoInstall = (noAutoUpdate == 0);

            bool isProtected = featureDeferred && qualityOn && autoInstall;

            string details = $"Feature Updates: {(featureDeferred ? "Deferred 365d" : "Not deferred")} | " +
                             $"Security Patches: {(qualityOn && autoInstall ? "Auto-installing" : "Blocked/Manual")} | " +
                             $"NoAutoUpdate: {noAutoUpdate}";

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking Windows Update policy: {ex.Message}");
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
                    var messages = new List<string>();

                    // Step 1: Backup current values
                    try { BackupManager.SaveValue(WuPolicyPath, "DeferFeatureUpdates"); } catch { }
                    try { BackupManager.SaveValue(WuPolicyPath, "DeferFeatureUpdatesPeriodInDays"); } catch { }
                    try { BackupManager.SaveValue(WuPolicyPath, "DeferQualityUpdates"); } catch { }
                    try { BackupManager.SaveValue(WuAuPolicyPath, "AutoInstallMinorUpdates"); } catch { }
                    try { BackupManager.SaveValue(WuAuPolicyPath, "NoAutoUpdate"); } catch { }

                    // Step 2: Write WindowsUpdate policy values
                    using (var wuKey = Registry.LocalMachine.CreateSubKey(WuPolicyPath, writable: true))
                    {
                        if (wuKey != null)
                        {
                            wuKey.SetValue("DeferFeatureUpdates", 1, RegistryValueKind.DWord);
                            wuKey.SetValue("DeferFeatureUpdatesPeriodInDays", 365, RegistryValueKind.DWord);
                            wuKey.SetValue("DeferQualityUpdates", 0, RegistryValueKind.DWord);
                            messages.Add("Feature updates deferred 365 days");
                            messages.Add("Security/quality patches: Auto-install PRESERVED");
                        }
                    }

                    // Step 3: Write AU policy values
                    using (var auKey = Registry.LocalMachine.CreateSubKey(WuAuPolicyPath, writable: true))
                    {
                        if (auKey != null)
                        {
                            auKey.SetValue("AutoInstallMinorUpdates", 1, RegistryValueKind.DWord);
                            auKey.SetValue("NoAutoUpdate", 0, RegistryValueKind.DWord);
                            messages.Add("Auto-update: Kept enabled (NoAutoUpdate=0)");
                        }
                    }

                    // Step 4: Mark Aegis State Sentinel
                    using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.SetValue(SecUpdatesSentinelVal, 1, RegistryValueKind.DWord);
                    }

                    return ProtectionResult.Ok(
                        "⚠️ Security-first update policy configured (TrustedInstaller privilege). " +
                        string.Join("; ", messages) +
                        " NOTE: Windows 11 version upgrades (25H2, 26H2) are deferred but will eventually install. Security patches install immediately.");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying Windows Update policies.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error configuring update policies: {ex.Message}", ex);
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
                    string[] wuVals = { "DeferFeatureUpdates", "DeferFeatureUpdatesPeriodInDays", "DeferQualityUpdates" };
                    foreach (var val in wuVals)
                    {
                        try 
                        {
                            if (BackupManager.GetBackupValue(WuPolicyPath, val) == null)
                            {
                                using var key = Registry.LocalMachine.OpenSubKey(WuPolicyPath, writable: true);
                                key?.DeleteValue(val, throwOnMissingValue: false);
                            }
                            else
                            {
                                BackupManager.RestoreValue(WuPolicyPath, val);
                            }
                        } catch { }
                    }

                    string[] auVals = { "AutoInstallMinorUpdates", "NoAutoUpdate" };
                    foreach (var val in auVals)
                    {
                        try 
                        {
                            if (BackupManager.GetBackupValue(WuAuPolicyPath, val) == null)
                            {
                                using var key = Registry.LocalMachine.OpenSubKey(WuAuPolicyPath, writable: true);
                                key?.DeleteValue(val, throwOnMissingValue: false);
                            }
                            else
                            {
                                BackupManager.RestoreValue(WuAuPolicyPath, val);
                            }
                        } catch { }
                    }

                    // Remove sentinel
                    using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.DeleteValue(SecUpdatesSentinelVal, throwOnMissingValue: false);
                    }

                    return ProtectionResult.Ok(
                        "Windows Update policy restored to defaults. Feature and quality updates will follow Microsoft's default schedule.");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting Windows Update policies.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting update policies: {ex.Message}", ex);
            }
        });
    }
}

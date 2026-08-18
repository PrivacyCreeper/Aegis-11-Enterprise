using System.IO;
using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class PrefetchCleanerProtection : IProtection
{
    private const string PrefetchRegPath = @"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters";
    private const string PrefetchDir = @"C:\Windows\Prefetch";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string SentinelVal = "PrefetchDisabled";

    public string Id => "forensics_prefetch";
    public string Name => "Prefetch Execution Artifact Sanitizer & Service Lockdown";
    public string RiskLevel => "MEDIUM";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
            {
                int enablePrefetch = -1;
                using (var key = Registry.LocalMachine.OpenSubKey(PrefetchRegPath))
                {
                    if (key?.GetValue("EnablePrefetcher") is int v)
                    {
                        enablePrefetch = v;
                    }
                }

                int count = 0;
                if (Directory.Exists(PrefetchDir))
                {
                    try { count = Directory.GetFiles(PrefetchDir, "*.pf").Length; } catch { }
                }

                bool isProtected = enablePrefetch == 0 && count == 0;
                string details = $"Prefetcher: {(enablePrefetch == 0 ? "Disabled (0)" : $"Active ({enablePrefetch})")} | .pf artifacts: {count}";

                return new ProtectionStatus(isProtected, details);
            });
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking prefetch status: {ex.Message}");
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

                    // Step 1: Backup & disable Prefetcher in registry
                    BackupManager.SaveValue(PrefetchRegPath, "EnablePrefetcher");
                    using (var key = Registry.LocalMachine.CreateSubKey(PrefetchRegPath, writable: true))
                    {
                        key?.SetValue("EnablePrefetcher", 0, RegistryValueKind.DWord);
                    }
                    messages.Add("EnablePrefetcher set to 0");

                    // Step 2: Delete .pf files
                    int deleted = 0;
                    if (Directory.Exists(PrefetchDir))
                    {
                        foreach (var file in Directory.GetFiles(PrefetchDir, "*.pf"))
                        {
                            try
                            {
                                File.Delete(file);
                                deleted++;
                            }
                            catch { }
                        }
                    }
                    messages.Add($"Purged {deleted} .pf execution artifacts");

                    using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.SetValue(SentinelVal, 1, RegistryValueKind.DWord);
                    }

                    return ProtectionResult.Ok("Prefetch execution tracking disabled (TrustedInstaller privilege). " + string.Join("; ", messages));
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying prefetch configuration.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error disabling prefetch: {ex.Message}", ex);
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
                    BackupManager.RestoreValue(PrefetchRegPath, "EnablePrefetcher");

                    using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.DeleteValue(SentinelVal, throwOnMissingValue: false);
                    }

                    return ProtectionResult.Ok("Prefetcher re-enabled (EnablePrefetcher restored).");
                });
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting prefetch: {ex.Message}", ex);
            }
        });
    }
}

using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class DnsCachePurgeProtection : IProtection
{
    private const string DnscacheParamsPath = @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string SentinelVal = "DnsCacheHardened";

    public string Id => "network_dns_cache";
    public string Name => "DNS Resolver Cache Snapshot, Flush & Zero-TTL Hardening";
    public string RiskLevel => "LOW";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
            {
                int maxCacheTtl = -1;
                int maxNegativeTtl = -1;
                using (var key = Registry.LocalMachine.OpenSubKey(DnscacheParamsPath))
                {
                    if (key?.GetValue("MaxCacheTtl") is int ttl) maxCacheTtl = ttl;
                    if (key?.GetValue("MaxNegativeCacheTtl") is int neg) maxNegativeTtl = neg;
                }

                bool isProtected = maxCacheTtl == 0 && maxNegativeTtl == 0;
                string details = isProtected
                    ? "DNS Cache: Zero-TTL Hardened (no local DNS query history persisted) ✓"
                    : $"DNS Cache: Standard TTL (MaxCacheTtl={maxCacheTtl}, MaxNegativeTtl={maxNegativeTtl})";

                return new ProtectionStatus(isProtected, details);
            });
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking DNS cache status: {ex.Message}");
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
                    // Step 1: Backup TTL values
                    try { BackupManager.SaveValue(DnscacheParamsPath, "MaxCacheTtl"); } catch { }
                    try { BackupManager.SaveValue(DnscacheParamsPath, "MaxNegativeCacheTtl"); } catch { }

                    // Step 2: Set Zero-TTL to eliminate in-memory resolver persistence
                    using (var key = Registry.LocalMachine.CreateSubKey(DnscacheParamsPath, writable: true))
                    {
                        key?.SetValue("MaxCacheTtl", 0, RegistryValueKind.DWord);
                        key?.SetValue("MaxNegativeCacheTtl", 0, RegistryValueKind.DWord);
                    }

                    // Step 3: Flush existing cache
                    ProcessRunner.Run("ipconfig.exe", "/flushdns", 10000);

                    using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.SetValue(SentinelVal, 1, RegistryValueKind.DWord);
                    }

                    return ProtectionResult.Ok("DNS cache flushed and resolver hardened with MaxCacheTtl=0 (TrustedInstaller privilege).");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied configuring DNS cache parameters.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error hardening DNS cache: {ex.Message}", ex);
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
                    try { BackupManager.RestoreValue(DnscacheParamsPath, "MaxCacheTtl"); } catch { }
                    try { BackupManager.RestoreValue(DnscacheParamsPath, "MaxNegativeCacheTtl"); } catch { }

                    using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.DeleteValue(SentinelVal, throwOnMissingValue: false);
                    }

                    ProcessRunner.Run("ipconfig.exe", "/flushdns", 10000);
                    return ProtectionResult.Ok("DNS resolver cache parameters restored to default.");
                });
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting DNS cache: {ex.Message}", ex);
            }
        });
    }
}

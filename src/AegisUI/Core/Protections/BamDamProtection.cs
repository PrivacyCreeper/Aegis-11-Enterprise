using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class BamDamProtection : IProtection
{
    private const string BamBasePath = @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings";
    private const string DamBasePath = @"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings";
    private const string DevicePrefix = @"\Device\";

    public string Id => "forensics_bam_dam";
    public string Name => "Wipe BAM/DAM Execution Timestamps";
    public string RiskLevel => "MEDIUM";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
            {
                int bamCount = CountDeviceValues(BamBasePath);
                int damCount = CountDeviceValues(DamBasePath);
                int total = bamCount + damCount;

                bool isWiped = total == 0;

                string details = $"BAM: {bamCount} execution records | " +
                                 $"DAM: {damCount} execution records | " +
                                 $"Total: {total} (0 = wiped)";

                return new ProtectionStatus(isWiped, details);
            });
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking BAM/DAM status: {ex.Message}");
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
                    int totalDeleted = 0;
                    var profilesTouched = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                    // Wipe BAM and DAM device values with TrustedInstaller privileges
                    totalDeleted += WipeDeviceValues(BamBasePath, profilesTouched);
                    totalDeleted += WipeDeviceValues(DamBasePath, profilesTouched);

                    return ProtectionResult.Ok(
                        $"BAM/DAM execution timestamps wiped (TrustedInstaller privilege). " +
                        $"{totalDeleted} records removed across {profilesTouched.Count} user profiles.");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying BAM/DAM registry.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error wiping BAM/DAM records: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            return ProtectionResult.Ok(
                "BAM/DAM timestamps are automatically rebuilt by Windows as programs execute. " +
                "No restoration needed — records will repopulate with fresh timestamps on next application launch.");
        });
    }

    private static int CountDeviceValues(string basePath)
    {
        int count = 0;
        using var baseKey = Registry.LocalMachine.OpenSubKey(basePath);
        if (baseKey == null)
        {
            return 0;
        }

        foreach (var sid in baseKey.GetSubKeyNames())
        {
            using var sidKey = baseKey.OpenSubKey(sid);
            if (sidKey != null)
            {
                foreach (var valName in sidKey.GetValueNames())
                {
                    if (valName.StartsWith(DevicePrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        count++;
                    }
                }
            }
        }

        return count;
    }

    private static int WipeDeviceValues(string basePath, HashSet<string> profilesTouched)
    {
        int deleted = 0;
        using var baseKey = Registry.LocalMachine.OpenSubKey(basePath, writable: true);
        if (baseKey == null)
        {
            return 0;
        }

        foreach (var sid in baseKey.GetSubKeyNames())
        {
            using var sidKey = baseKey.OpenSubKey(sid, writable: true);
            if (sidKey != null)
            {
                profilesTouched.Add(sid);
                foreach (var valName in sidKey.GetValueNames())
                {
                    if (valName.StartsWith(DevicePrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        sidKey.DeleteValue(valName, throwOnMissingValue: false);
                        deleted++;
                    }
                }
            }
        }

        return deleted;
    }
}

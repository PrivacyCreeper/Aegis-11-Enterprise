using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class AsrRulesProtection : IProtection
{
    private static readonly Dictionary<string, string> AsrRules = new()
    {
        ["56a863a9-875e-4185-98a7-b882c64b5ce5"] =
            "Block abuse of exploited vulnerable signed drivers",
        ["7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c"] =
            "Block Adobe Reader from creating child processes",
        ["d4f940ab-401b-4efc-aadc-ad5f3c50688a"] =
            "Block Office apps from creating child processes",
        ["9e6c4e1f-7d60-472f-ba1a-a39ef669e4b0"] =
            "Block credential stealing from LSASS",
        ["be9ba2d9-53ea-4cdc-84e5-9b1eeee46550"] =
            "Block executable content from email/webmail clients",
        ["3b576869-a4ec-4529-8536-b80a7769e899"] =
            "Block Office from creating executable content",
        ["75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84"] =
            "Block Office from injecting into other processes",
        ["26190899-1602-49e8-8b27-eb1d0a1ce869"] =
            "Block Win32 API calls from Office macros",
        ["b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4"] =
            "Block untrusted/unsigned processes from USB",
        ["01443614-cd74-433a-b99e-2ecdc07bfc25"] =
            "Block executable files unless they meet prevalence/age criteria",
        ["5beb7efe-fd9a-4556-801d-275e5ffc04cc"] =
            "Block execution of potentially obfuscated scripts",
        ["d3e037e1-3eb8-44c8-a917-57927947596d"] =
            "Block JavaScript or VBScript from launching downloaded executables",
        ["e6db77e5-3df2-4cf1-b95a-636979351e5b"] =
            "Block persistence through WMI event subscription",
        ["c1db55ab-c21a-4637-bb3f-a12568109d35"] =
            "Use advanced protection against ransomware",
        ["d1e49aac-8f56-4280-b9ba-993a6d77406c"] =
            "Block process creations originating from PSExec and WMI commands",
        ["a8f5898e-1dc8-49a9-9878-85004b8a61e6"] =
            "Block Webshell creation for Servers"
    };

    private const string AsrBasePath =
        @"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR";
    private const string AsrRulesSubPath =
        @"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules";

    public string Id => "kernel_asr_rules";
    public string Name => "Attack Surface Reduction Rules (16 Rules)";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            bool asrEnabled = false;
            using (var key = Registry.LocalMachine.OpenSubKey(AsrBasePath))
            {
                asrEnabled = key?.GetValue("ExploitGuard_ASR_Rules") is int val && val == 1;
            }

            int blockCount = 0;
            int auditCount = 0;

            using (var rulesKey = Registry.LocalMachine.OpenSubKey(AsrRulesSubPath))
            {
                if (rulesKey != null)
                {
                    foreach (var guid in AsrRules.Keys)
                    {
                        object? ruleVal = rulesKey.GetValue(guid);
                        if (ruleVal is string s)
                        {
                            if (s == "1") blockCount++;
                            else if (s == "2") auditCount++;
                        }
                        else if (ruleVal is int i)
                        {
                            if (i == 1) blockCount++;
                            else if (i == 2) auditCount++;
                        }
                    }
                }
            }

            bool isProtected = asrEnabled && (blockCount == AsrRules.Count);

            string statusText = asrEnabled
                ? (blockCount == AsrRules.Count ? "Enforced (100% Block)" : (blockCount > 0 ? "Partially Active" : (auditCount > 0 ? "Audit Mode" : "Disabled")))
                : "Disabled";

            string details = $"ASR: {statusText} | Block: {blockCount}/{AsrRules.Count} | Audit: {auditCount}/{AsrRules.Count}";

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking ASR status: {ex.Message}");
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

                    // Step 1: Atomic Backup Staging — Take ALL backups BEFORE writing anything
                    BackupManager.SaveValue(AsrBasePath, "ExploitGuard_ASR_Rules");
                    foreach (var guid in AsrRules.Keys)
                    {
                        BackupManager.SaveValue(AsrRulesSubPath, guid);
                    }

                    // Step 2: Enable ExploitGuard_ASR_Rules = 1
                    using (var baseKey = Registry.LocalMachine.CreateSubKey(AsrBasePath, writable: true))
                    {
                        if (baseKey == null)
                        {
                            return ProtectionResult.Fail($"Failed to open or create registry path: HKLM\\{AsrBasePath}");
                        }
                        baseKey.SetValue("ExploitGuard_ASR_Rules", 1, RegistryValueKind.DWord);
                    }

                    // Step 3: Write all 16 individual ASR rules = "1" (Block)
                    int successCount = 0;
                    int failCount = 0;

                    using (var rulesKey = Registry.LocalMachine.CreateSubKey(AsrRulesSubPath, writable: true))
                    {
                        if (rulesKey == null)
                        {
                            return ProtectionResult.Fail($"Failed to open or create registry path: HKLM\\{AsrRulesSubPath}");
                        }

                        foreach (var (guid, description) in AsrRules)
                        {
                            try
                            {
                                rulesKey.SetValue(guid, "1", RegistryValueKind.String);
                                successCount++;
                                messages.Add($"✓ {description}");
                            }
                            catch (Exception ex)
                            {
                                failCount++;
                                messages.Add($"✗ {description}: {ex.Message}");
                            }
                        }
                    }

                    return ProtectionResult.Ok(
                        $"ASR Rules enforced: {successCount}/{AsrRules.Count} (Failed: {failCount}). " +
                        "Defender will enforce all attack surface reduction policies immediately without reboot.");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying Defender ASR registry. Administrator/TrustedInstaller privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying ASR rules: {ex.Message}", ex);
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
                    int restoredCount = 0;
                    int deletedCount = 0;

                    // Step 1: Restore or delete master ASR policy
                    if (!BackupManager.HasBackup(AsrBasePath, "ExploitGuard_ASR_Rules") || BackupManager.GetBackupValue(AsrBasePath, "ExploitGuard_ASR_Rules") == null)
                    {
                        using var baseKey = Registry.LocalMachine.OpenSubKey(AsrBasePath, writable: true);
                        baseKey?.DeleteValue("ExploitGuard_ASR_Rules", throwOnMissingValue: false);
                    }
                    else
                    {
                        BackupManager.RestoreValue(AsrBasePath, "ExploitGuard_ASR_Rules");
                    }

                    // Step 2: Restore or cleanly delete all individual rule values
                    using (var rulesKey = Registry.LocalMachine.OpenSubKey(AsrRulesSubPath, writable: true))
                    {
                        if (rulesKey != null)
                        {
                            foreach (var guid in AsrRules.Keys)
                            {
                                if (!BackupManager.HasBackup(AsrRulesSubPath, guid) || BackupManager.GetBackupValue(AsrRulesSubPath, guid) == null)
                                {
                                    rulesKey.DeleteValue(guid, throwOnMissingValue: false);
                                    deletedCount++;
                                }
                                else
                                {
                                    BackupManager.RestoreValue(AsrRulesSubPath, guid);
                                    restoredCount++;
                                }
                            }
                        }
                    }

                    return ProtectionResult.Ok(
                        $"ASR Rules reverted to Windows defaults ({deletedCount} overrides deleted, {restoredCount} previous rules restored).");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting Defender ASR registry.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting ASR rules: {ex.Message}", ex);
            }
        });
    }
}

using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class HvciProtection : IProtection
{
    private const string DeviceGuardPath = @"SYSTEM\CurrentControlSet\Control\DeviceGuard";
    private const string DeviceGuardScenariosPath = @"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity";
    private const string SecureBootStatePath = @"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";

    public string Id => "kernel_hvci";
    public string Name => "Hypervisor-Protected Code Integrity (HVCI / Memory Integrity)";
    public bool RequiresReboot => true;
    public string RiskLevel => "MEDIUM";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            int vbsEnabled = 0;
            using (var key = Registry.LocalMachine.OpenSubKey(DeviceGuardPath))
            {
                if (key?.GetValue("EnableVirtualizationBasedSecurity") is int vbs)
                {
                    vbsEnabled = vbs;
                }
            }

            int hvciEnabled = 0;
            int wasEnabledBy = 0;
            bool scenarioConfigured = false;
            using (var key = Registry.LocalMachine.OpenSubKey(DeviceGuardScenariosPath))
            {
                if (key != null)
                {
                    scenarioConfigured = true;
                    if (key.GetValue("Enabled") is int enabled) hvciEnabled = enabled;
                    if (key.GetValue("WasEnabledBy") is int by) wasEnabledBy = by;
                }
            }

            bool isProtected = (vbsEnabled == 1) && (hvciEnabled == 1);

            string details;
            if (!scenarioConfigured && vbsEnabled == 0)
            {
                details = "HVCI: Not configured";
            }
            else
            {
                details = $"VBS: {(vbsEnabled == 1 ? "On" : "Off")} | " +
                          $"HVCI: {(hvciEnabled == 1 ? "On (1)" : "Off (0)")} | " +
                          $"WasEnabledBy: {wasEnabledBy}";
            }

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking HVCI status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Execute hardware/firmware pre-checks
                if (!CheckPrerequisites(out string failReason))
                {
                    return ProtectionResult.Fail(failReason);
                }

                // Step 2: Backup existing values before any modification
                BackupManager.SaveValue(DeviceGuardPath, "EnableVirtualizationBasedSecurity");
                BackupManager.SaveValue(DeviceGuardPath, "RequirePlatformSecurityFeatures");
                BackupManager.SaveValue(DeviceGuardScenariosPath, "Enabled");
                BackupManager.SaveValue(DeviceGuardScenariosPath, "Locked");

                // Step 3: Write DeviceGuard baseline policy
                using (var dgKey = Registry.LocalMachine.CreateSubKey(DeviceGuardPath, writable: true))
                {
                    if (dgKey == null)
                    {
                        return ProtectionResult.Fail($"Failed to open or create registry path: HKLM\\{DeviceGuardPath}");
                    }
                    dgKey.SetValue("EnableVirtualizationBasedSecurity", 1, RegistryValueKind.DWord);
                    dgKey.SetValue("RequirePlatformSecurityFeatures", 1, RegistryValueKind.DWord); // 1 = Secure Boot only (avoids DMA requirement lock)
                }

                // Step 4: Write HVCI scenario policy
                using (var scenarioKey = Registry.LocalMachine.CreateSubKey(DeviceGuardScenariosPath, writable: true))
                {
                    if (scenarioKey == null)
                    {
                        return ProtectionResult.Fail($"Failed to open or create registry path: HKLM\\{DeviceGuardScenariosPath}");
                    }
                    scenarioKey.SetValue("Enabled", 1, RegistryValueKind.DWord);
                    scenarioKey.SetValue("Locked", 0, RegistryValueKind.DWord); // 0 = without UEFI lock (allows clean revert)
                }

                // Step 5: Mark Aegis State Sentinel
                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.SetValue("HvciEnabled", 1, RegistryValueKind.DWord);
                }

                return ProtectionResult.Ok(
                    "⚠️ REBOOT REQUIRED: HVCI (Memory Integrity) will activate on next restart. " +
                    "Pre-checks passed: Secure Boot ✓ | Hyper-V ✓. " +
                    "Locked=0 ensures this setting can be reverted without UEFI access.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying DeviceGuard registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying HVCI protection: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Ensure parent paths exist before restoring
                using (Registry.LocalMachine.CreateSubKey(DeviceGuardScenariosPath, writable: true)) { }

                // Restore all saved values
                BackupManager.RestoreValue(DeviceGuardPath, "EnableVirtualizationBasedSecurity");
                BackupManager.RestoreValue(DeviceGuardPath, "RequirePlatformSecurityFeatures");
                BackupManager.RestoreValue(DeviceGuardScenariosPath, "Enabled");
                BackupManager.RestoreValue(DeviceGuardScenariosPath, "Locked");

                // Remove state sentinel
                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.DeleteValue("HvciEnabled", throwOnMissingValue: false);
                }

                return ProtectionResult.Ok(
                    "HVCI reverted. Reboot required to fully deactivate. Memory Integrity will be off after restart.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting DeviceGuard registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting HVCI protection: {ex.Message}", ex);
            }
        });
    }

    private static bool CheckPrerequisites(out string reason)
    {
        // Check 1 — Secure Boot
        try
        {
            using var sbKey = Registry.LocalMachine.OpenSubKey(SecureBootStatePath);
            int sbEnabled = 0;
            if (sbKey?.GetValue("UEFISecureBootEnabled") is int val)
            {
                sbEnabled = val;
            }

            if (sbEnabled != 1)
            {
                reason = "Secure Boot is not enabled. HVCI requires UEFI Secure Boot. Enable in BIOS/UEFI firmware settings.";
                return false;
            }
        }
        catch (Exception ex)
        {
            reason = $"Failed verifying Secure Boot state: {ex.Message}";
            return false;
        }

        // Check 2 — Hyper-V Hypervisor Availability
        bool hypervPresent = false;
        try
        {
            using (var virtKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization"))
            {
                if (virtKey != null) hypervPresent = true;
            }

            if (!hypervPresent)
            {
                using (var hvHostKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\HvHost"))
                {
                    if (hvHostKey != null) hypervPresent = true;
                }
            }
        }
        catch { }

        if (!hypervPresent)
        {
            reason = "Hyper-V is not available. HVCI requires Hyper-V. Enable via: Turn Windows Features On or Off → Hyper-V → Hyper-V Platform → Hyper-V Hypervisor.";
            return false;
        }

        reason = string.Empty;
        return true;
    }
}

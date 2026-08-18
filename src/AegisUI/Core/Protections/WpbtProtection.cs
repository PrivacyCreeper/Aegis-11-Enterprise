using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class WpbtProtection : IProtection
{
    private const string SessionManagerRegPath = @"SYSTEM\CurrentControlSet\Control\Session Manager";
    private const string DisableWpbtVal = "DisableWpbtExecution";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string WpbtSentinelVal = "WpbtDisabled";

    public string Id => "kernel_wpbt";
    public string Name => "Disable ACPI WPBT OEM Vendor Preboot Execution";
    public bool RequiresReboot => true;
    public string RiskLevel => "HIGH";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(SessionManagerRegPath);
            object? val = key?.GetValue(DisableWpbtVal);

            bool isProtected = false;
            string details;

            if (val is int intVal)
            {
                if (intVal == 1)
                {
                    isProtected = true;
                    details = "WPBT: Disabled (OEM preboot binary suppressed)";
                }
                else
                {
                    details = "WPBT: Enabled (OEM preboot binary will execute)";
                }
            }
            else
            {
                details = "WPBT: Not configured (Windows default — OEM binary executes)";
            }

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking WPBT status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Backup current value
                BackupManager.SaveValue(SessionManagerRegPath, DisableWpbtVal);

                // Step 2: Write DisableWpbtExecution = 1
                using (var key = Registry.LocalMachine.OpenSubKey(SessionManagerRegPath, writable: true))
                {
                    if (key == null)
                    {
                        return ProtectionResult.Fail("Session Manager registry path not accessible.");
                    }

                    key.SetValue(DisableWpbtVal, 1, RegistryValueKind.DWord);
                }

                // Step 3: Mark Aegis State Sentinel
                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.SetValue(WpbtSentinelVal, 1, RegistryValueKind.DWord);
                }

                return ProtectionResult.Ok(
                    "⚠️ REBOOT REQUIRED: WPBT OEM preboot execution disabled. " +
                    "DisableWpbtExecution=1 set in Session Manager. After reboot, " +
                    "Windows will suppress UEFI firmware-embedded executables. " +
                    "Warning: May affect legitimate OEM tools (BIOS updaters, " +
                    "antitheft clients) that rely on WPBT persistence.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying Session Manager registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error disabling WPBT: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Restore value from BackupManager
                BackupManager.RestoreValue(SessionManagerRegPath, DisableWpbtVal);

                // Step 1b: Verify value after RestoreValue; delete if still 1 (meaning backup was no-op)
                using (var key = Registry.LocalMachine.OpenSubKey(SessionManagerRegPath, writable: true))
                {
                    if (key != null)
                    {
                        if (key.GetValue(DisableWpbtVal) is int val && val == 1)
                        {
                            key.DeleteValue(DisableWpbtVal, throwOnMissingValue: false);
                        }
                    }
                }

                // Step 2: Remove sentinel
                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.DeleteValue(WpbtSentinelVal, throwOnMissingValue: false);
                }

                return ProtectionResult.Ok(
                    "WPBT suppression removed. Reboot required. After restart, " +
                    "OEM UEFI firmware executables will resume normal execution.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting Session Manager registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting WPBT: {ex.Message}", ex);
            }
        });
    }
}

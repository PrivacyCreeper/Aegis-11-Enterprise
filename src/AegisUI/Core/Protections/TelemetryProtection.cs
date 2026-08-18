using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class TelemetryProtection : IProtection
{
    private const string PolicyPath1 = @"SOFTWARE\Policies\Microsoft\Windows\DataCollection";
    private const string PolicyPath2 = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection";
    private const string ValueName = "AllowTelemetry";

    public string Id => "telemetry_diagtrack";
    public string Name => "Zero Telemetry Policy";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(PolicyPath1);
            if (key != null)
            {
                object? val = key.GetValue(ValueName);
                if (val is int intVal && intVal == 0)
                {
                    return new ProtectionStatus(true, "AllowTelemetry is 0 (Enterprise Security / Zero Telemetry)");
                }
                return new ProtectionStatus(false, $"AllowTelemetry is {val ?? "not set"} (Telemetry Enabled)");
            }

            return new ProtectionStatus(false, "DataCollection policy key does not exist (Default Telemetry Enabled)");
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Backup current values
                BackupManager.SaveValue(PolicyPath1, ValueName);
                BackupManager.SaveValue(PolicyPath2, ValueName);

                // Step 2: Set Policy 1 (Group Policy path)
                using (var key1 = Registry.LocalMachine.CreateSubKey(PolicyPath1, writable: true))
                {
                    if (key1 == null)
                    {
                        return ProtectionResult.Fail($"Failed to open or create registry path: HKLM\\{PolicyPath1}");
                    }
                    key1.SetValue(ValueName, 0, RegistryValueKind.DWord);
                }

                // Step 3: Set Policy 2 (CurrentVersion path)
                using (var key2 = Registry.LocalMachine.CreateSubKey(PolicyPath2, writable: true))
                {
                    if (key2 == null)
                    {
                        return ProtectionResult.Fail($"Failed to open or create registry path: HKLM\\{PolicyPath2}");
                    }
                    key2.SetValue(ValueName, 0, RegistryValueKind.DWord);
                }

                return ProtectionResult.Ok("Zero Telemetry Policy applied successfully (AllowTelemetry = 0).");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying telemetry registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying telemetry registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying Zero Telemetry Policy: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Restore or remove values using BackupManager
                BackupManager.RestoreValue(PolicyPath1, ValueName);
                BackupManager.RestoreValue(PolicyPath2, ValueName);

                // Step 2: Ensure any unbacked overrides are cleanly removed
                using (var key1 = Registry.LocalMachine.OpenSubKey(PolicyPath1, writable: true))
                {
                    if (key1 != null && BackupManager.GetBackupValue(PolicyPath1, ValueName) == null)
                    {
                        key1.DeleteValue(ValueName, throwOnMissingValue: false);
                    }
                }

                using (var key2 = Registry.LocalMachine.OpenSubKey(PolicyPath2, writable: true))
                {
                    if (key2 != null && BackupManager.GetBackupValue(PolicyPath2, ValueName) == null)
                    {
                        key2.DeleteValue(ValueName, throwOnMissingValue: false);
                    }
                }

                return ProtectionResult.Ok("Zero Telemetry Policy reverted to Windows defaults.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting telemetry registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting telemetry registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting Zero Telemetry Policy: {ex.Message}", ex);
            }
        });
    }
}

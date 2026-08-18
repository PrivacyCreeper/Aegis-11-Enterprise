using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class DeliveryOptimizationProtection : IProtection
{
    private const string PolicyPath = @"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization";
    private const string DownloadModeValue = "DODownloadMode";
    private const string MaxUploadBandwidthValue = "DOMaxUploadBandwidth";

    public string Id => "telemetry_dosvc_lan";
    public string Name => "Delivery Optimization LAN-Only Mode";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(PolicyPath);
            if (key == null)
            {
                return new ProtectionStatus(false, "DODownloadMode: unset (Default — Internet P2P unrestricted)");
            }

            object? val = key.GetValue(DownloadModeValue);
            if (val is int intVal)
            {
                string label = intVal switch
                {
                    0 => "HTTP Only (No P2P)",
                    1 => "LAN Only (Restricted)",
                    2 => "Internet P2P (Default/Unrestricted)",
                    3 => "Internet P2P with Group (Unrestricted)",
                    _ => $"Custom mode ({intVal})"
                };

                bool isActive = intVal == 0 || intVal == 1;
                return new ProtectionStatus(isActive, $"DODownloadMode: {intVal} — {label}");
            }

            return new ProtectionStatus(false, "DODownloadMode: missing (Default — Internet P2P unrestricted)");
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking Delivery Optimization status: {ex.Message}");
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
                    // Step 1: Backup current values
                    BackupManager.SaveValue(PolicyPath, DownloadModeValue);
                    BackupManager.SaveValue(PolicyPath, MaxUploadBandwidthValue);

                    // Step 2: Write hardening policy to HKLM
                    using (var key = Registry.LocalMachine.CreateSubKey(PolicyPath, writable: true))
                    {
                        if (key == null)
                        {
                            return ProtectionResult.Fail($"Failed to open or create registry path: HKLM\\{PolicyPath}");
                        }

                        key.SetValue(DownloadModeValue, 1, RegistryValueKind.DWord); // 1 = LAN Only
                        key.SetValue(MaxUploadBandwidthValue, 0, RegistryValueKind.DWord); // 0 = No upload to internet peers
                    }

                    return ProtectionResult.Ok("Delivery Optimization restricted to LAN-only mode (DODownloadMode=1, DOMaxUploadBandwidth=0).");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying Delivery Optimization registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying Delivery Optimization registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying Delivery Optimization policy: {ex.Message}", ex);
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
                    string[] values = { DownloadModeValue, MaxUploadBandwidthValue };
                    foreach (var val in values)
                    {
                        if (BackupManager.GetBackupValue(PolicyPath, val) == null)
                        {
                            using var key = Registry.LocalMachine.OpenSubKey(PolicyPath, writable: true);
                            key?.DeleteValue(val, throwOnMissingValue: false);
                        }
                        else
                        {
                            BackupManager.RestoreValue(PolicyPath, val);
                        }
                    }

                    return ProtectionResult.Ok("Delivery Optimization policy reverted to Windows default (Internet P2P enabled).");
                });
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting Delivery Optimization registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting Delivery Optimization registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting Delivery Optimization policy: {ex.Message}", ex);
            }
        });
    }
}

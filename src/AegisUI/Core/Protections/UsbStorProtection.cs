using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class UsbStorProtection : IProtection
{
    private const string UsbStorRegPath = @"SYSTEM\CurrentControlSet\Services\USBSTOR";
    private const string UsbStorStartVal = "Start";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string UsbStorSentinelVal = "UsbStorDisabled";

    public string Id => "kernel_usbstor";
    public string Name => "Disable USB Mass Storage (Block BadUSB/Rubber Ducky)";
    public string RiskLevel => "HIGH";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            int startVal = -1;
            bool keyExists = false;

            using (var key = Registry.LocalMachine.OpenSubKey(UsbStorRegPath))
            {
                if (key != null)
                {
                    keyExists = true;
                    if (key.GetValue(UsbStorStartVal) is int s)
                    {
                        startVal = s;
                    }
                }
            }

            bool isProtected = (startVal == 4);

            string details;
            if (!keyExists)
            {
                details = "USBSTOR: Registry key not found (driver may be stripped)";
            }
            else
            {
                string startLabel = startVal switch
                {
                    4 => "Disabled (4)",
                    3 => "Manual (3)",
                    2 => "Auto (2)",
                    0 => "Boot (0)",
                    _ => $"Unknown ({startVal})"
                };

                details = $"USBSTOR Driver: {startLabel} | USB drives: {(isProtected ? "Blocked" : "Allowed")}";
            }

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking USBSTOR status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Backup current Start value
                BackupManager.SaveValue(UsbStorRegPath, UsbStorStartVal);

                // Step 2: Write Start = 4 (Disabled)
                using (var key = Registry.LocalMachine.OpenSubKey(UsbStorRegPath, writable: true))
                {
                    if (key == null)
                    {
                        return ProtectionResult.Fail(
                            "USBSTOR registry key not found. Driver may not be present on this system.");
                    }

                    key.SetValue(UsbStorStartVal, 4, RegistryValueKind.DWord);
                }

                // Step 3: Mark Aegis State Sentinel
                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.SetValue(UsbStorSentinelVal, 1, RegistryValueKind.DWord);
                }

                // Step 4: Return Ok with mandatory warning
                return ProtectionResult.Ok(
                    "⚠️ WARNING: USB mass storage devices (flash drives, external drives) will NOT mount " +
                    "until this protection is reverted. Keyboard, mouse, and HID devices are NOT affected. " +
                    "USBSTOR driver disabled (Start=4). Effective on next device plug-in event. " +
                    "Existing mounted drives remain until ejected.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying USBSTOR registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying USBSTOR protection: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Restore Start value from BackupManager
                BackupManager.RestoreValue(UsbStorRegPath, UsbStorStartVal);

                // Step 1b: Verify value was restored; fallback to Start=3 (Manual) if still 4 or missing
                using (var key = Registry.LocalMachine.OpenSubKey(UsbStorRegPath, writable: true))
                {
                    if (key != null)
                    {
                        object? val = key.GetValue(UsbStorStartVal);
                        if (val == null || (val is int intVal && intVal == 4))
                        {
                            key.SetValue(UsbStorStartVal, 3, RegistryValueKind.DWord);
                        }
                    }
                }

                // Step 2: Remove state sentinel
                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.DeleteValue(UsbStorSentinelVal, throwOnMissingValue: false);
                }

                return ProtectionResult.Ok(
                    "USB mass storage driver re-enabled (Start restored). USB drives will mount normally on next plug-in.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting USBSTOR registry. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting USBSTOR protection: {ex.Message}", ex);
            }
        });
    }
}

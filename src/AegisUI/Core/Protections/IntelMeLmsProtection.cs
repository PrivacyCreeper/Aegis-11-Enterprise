using System.Security;
using System.ServiceProcess;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class IntelMeLmsProtection : IProtection
{
    private const string LmsServiceName = "LMS";
    private const string LmsServiceRegPath = @"SYSTEM\CurrentControlSet\Services\LMS";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string LmsSentinelVal = "IntelLmsDisabled";

    public string Id => "kernel_intel_lms";
    public string Name => "Disable Intel ME Local Manageability Service (LMS)";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(LmsServiceRegPath);
            if (key == null)
            {
                return new ProtectionStatus(false, "Intel LMS: Not installed (Intel ME LMS absent on this system)");
            }

            int startVal = -1;
            if (key.GetValue("Start") is int s)
            {
                startVal = s;
            }

            bool isProtected = (startVal == 4);

            string startLabel = startVal switch
            {
                4 => "Disabled (4)",
                2 => "Auto (2)",
                3 => "Manual (3)",
                _ => $"Unknown ({startVal})"
            };

            string details = $"Intel LMS Service: {startLabel}";
            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking Intel LMS status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Check if LMS service is installed
                using (var testKey = Registry.LocalMachine.OpenSubKey(LmsServiceRegPath))
                {
                    if (testKey == null)
                    {
                        return ProtectionResult.Ok(
                            "Intel LMS not installed on this system. " +
                            "No action required (AMD or non-ME Intel platform).");
                    }
                }

                // Step 2: Backup registry value
                BackupManager.SaveValue(LmsServiceRegPath, "Start");

                // Step 3: Stop the service via ServiceController if running
                try
                {
                    using var sc = new ServiceController(LmsServiceName);
                    if (sc.Status == ServiceControllerStatus.Running || sc.Status == ServiceControllerStatus.StartPending)
                    {
                        sc.Stop();
                        try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15)); } catch { }
                    }
                }
                catch (InvalidOperationException)
                {
                    // Service object unavailable, continue to registry configuration
                }

                // Step 4: Set Start = 4 in registry
                using (var key = Registry.LocalMachine.OpenSubKey(LmsServiceRegPath, writable: true))
                {
                    if (key != null)
                    {
                        key.SetValue("Start", 4, RegistryValueKind.DWord);
                    }
                }

                // Step 5: Mark Aegis State Sentinel
                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.SetValue(LmsSentinelVal, 1, RegistryValueKind.DWord);
                }

                return ProtectionResult.Ok(
                    "Intel ME LMS service stopped and disabled (Start=4). " +
                    "Local TCP interface to Intel Management Engine closed. " +
                    "ME firmware continues operating normally — only Windows " +
                    "API exposure is eliminated.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying Intel LMS service. Administrator privileges required.", ex);
            }
            catch (InvalidOperationException ex)
            {
                return ProtectionResult.Fail($"Intel LMS service interaction failed: {ex.Message}", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error disabling Intel LMS: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Check if LMS service exists
                using (var testKey = Registry.LocalMachine.OpenSubKey(LmsServiceRegPath))
                {
                    if (testKey == null)
                    {
                        return ProtectionResult.Ok("Intel LMS was not installed. Nothing to revert.");
                    }
                }

                // Step 2: Restore Start value
                BackupManager.RestoreValue(LmsServiceRegPath, "Start");

                // Step 3: Start service if restored to auto/manual
                using (var key = Registry.LocalMachine.OpenSubKey(LmsServiceRegPath))
                {
                    if (key?.GetValue("Start") is int startVal && (startVal == 2 || startVal == 3))
                    {
                        try
                        {
                            using var sc = new ServiceController(LmsServiceName);
                            if (sc.Status == ServiceControllerStatus.Stopped)
                            {
                                sc.Start();
                                try { sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(15)); } catch { }
                            }
                        }
                        catch { }
                    }
                }

                // Step 4: Remove sentinel
                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.DeleteValue(LmsSentinelVal, throwOnMissingValue: false);
                }

                return ProtectionResult.Ok("Intel LMS service restored to previous state.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting Intel LMS service. Administrator privileges required.", ex);
            }
            catch (InvalidOperationException ex)
            {
                return ProtectionResult.Fail($"Intel LMS service interaction failed: {ex.Message}", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting registry.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting Intel LMS: {ex.Message}", ex);
            }
        });
    }
}

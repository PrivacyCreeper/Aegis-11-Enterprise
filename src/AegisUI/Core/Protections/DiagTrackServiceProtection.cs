using System.Security;
using System.ServiceProcess;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class DiagTrackServiceProtection : IProtection
{
    private static readonly string[] TargetServices = { "DiagTrack", "dmwappushservice" };

    public string Id => "telemetry_diagtrack_service";
    public string Name => "Kill DiagTrack & dmwappushservice";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            var detailsList = new List<string>();
            bool allDisabledAndStopped = true;

            foreach (var serviceName in TargetServices)
            {
                string regPath = $@"SYSTEM\CurrentControlSet\Services\{serviceName}";
                int startType = -1;

                using (var key = Registry.LocalMachine.OpenSubKey(regPath))
                {
                    if (key != null)
                    {
                        object? val = key.GetValue("Start");
                        if (val is int intVal)
                        {
                            startType = intVal;
                        }
                    }
                }

                ServiceControllerStatus status = ServiceControllerStatus.Stopped;
                bool serviceFound = false;

                try
                {
                    using var sc = new ServiceController(serviceName);
                    status = sc.Status;
                    serviceFound = true;
                }
                catch (InvalidOperationException)
                {
                    // Service not installed on this system
                    serviceFound = false;
                }

                if (!serviceFound)
                {
                    detailsList.Add($"{serviceName}: Not Installed");
                    continue;
                }

                string statusText = status.ToString();
                string startText = startType switch
                {
                    2 => "Automatic",
                    3 => "Manual",
                    4 => "Disabled",
                    _ => $"Unknown ({startType})"
                };

                detailsList.Add($"{serviceName}: {statusText} ({startText})");

                if (status != ServiceControllerStatus.Stopped || startType != 4)
                {
                    allDisabledAndStopped = false;
                }
            }

            string combinedDetails = string.Join(", ", detailsList);
            return new ProtectionStatus(allDisabledAndStopped, combinedDetails);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking service status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                var messages = new List<string>();

                foreach (var serviceName in TargetServices)
                {
                    string regPath = $@"SYSTEM\CurrentControlSet\Services\{serviceName}";

                    // Step 1: Backup current startup value
                    BackupManager.SaveValue(regPath, "Start");

                    // Step 2: Stop service if running
                    try
                    {
                        using var sc = new ServiceController(serviceName);
                        if (sc.Status == ServiceControllerStatus.Running || sc.Status == ServiceControllerStatus.StartPending)
                        {
                            sc.Stop();
                            try
                            {
                                sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(10));
                                messages.Add($"{serviceName} stopped");
                            }
                            catch (System.ServiceProcess.TimeoutException)
                            {
                                messages.Add($"{serviceName} stop requested (timed out after 10s)");
                            }
                        }
                        else
                        {
                            messages.Add($"{serviceName} already {sc.Status}");
                        }
                    }
                    catch (InvalidOperationException)
                    {
                        messages.Add($"{serviceName} not installed");
                    }

                    // Step 3: Set Start = 4 (Disabled)
                    using (var key = Registry.LocalMachine.CreateSubKey(regPath, writable: true))
                    {
                        if (key != null)
                        {
                            key.SetValue("Start", 4, RegistryValueKind.DWord);
                            messages.Add($"{serviceName} set to Disabled");
                        }
                    }
                }

                return ProtectionResult.Ok($"Services neutralized: {string.Join("; ", messages)}.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying services. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented modifying services.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error stopping telemetry services: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                var messages = new List<string>();

                foreach (var serviceName in TargetServices)
                {
                    string regPath = $@"SYSTEM\CurrentControlSet\Services\{serviceName}";

                    // Step 1: Restore startup value from backup
                    BackupManager.RestoreValue(regPath, "Start");

                    // Step 2: If still 4 or missing, set safe default (DiagTrack = 2 Automatic, dmwappushservice = 3 Manual)
                    using (var key = Registry.LocalMachine.CreateSubKey(regPath, writable: true))
                    {
                        if (key != null)
                        {
                            object? val = key.GetValue("Start");
                            if (val == null || (val is int intVal && intVal == 4))
                            {
                                int defaultStart = serviceName == "DiagTrack" ? 2 : 3;
                                key.SetValue("Start", defaultStart, RegistryValueKind.DWord);
                            }
                        }
                    }

                    // Step 3: Attempt to start DiagTrack
                    if (serviceName == "DiagTrack")
                    {
                        try
                        {
                            using var sc = new ServiceController(serviceName);
                            if (sc.Status == ServiceControllerStatus.Stopped)
                            {
                                sc.Start();
                                messages.Add("DiagTrack started");
                            }
                        }
                        catch (Exception ex)
                        {
                            messages.Add($"DiagTrack start error ({ex.Message})");
                        }
                    }

                    messages.Add($"{serviceName} restored to default");
                }

                return ProtectionResult.Ok($"Services reverted to Windows defaults: {string.Join("; ", messages)}.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting services. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented reverting services.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting telemetry services: {ex.Message}", ex);
            }
        });
    }
}

using System.IO;
using System.Security;
using System.ServiceProcess;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class NvidiaTelemetryProtection : IProtection
{
    private const string NvServiceName = "NvTelemetryContainer";
    private const string NvServiceRegPath = @"SYSTEM\CurrentControlSet\Services\NvTelemetryContainer";
    private const string NvControlPanelRegPath = @"SOFTWARE\NVIDIA Corporation\NvControlPanel2\Client";
    private const string NvOptInValName = "OptInOrOutPreference";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string NvSentinelVal = "NvTelemetryDisabled";

    private static readonly string[] NvTaskPatterns =
    {
        @"\NvTmRepOnLogon_",
        @"\NvTmRep_CrashReport",
        @"\NvDriverUpdateCheckDaily"
    };

    public string Id => "kernel_nvidia_telemetry";
    public string Name => "Disable NVIDIA Telemetry & Reporting Services";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            int serviceStart = -1;
            bool serviceInstalled = false;
            using (var key = Registry.LocalMachine.OpenSubKey(NvServiceRegPath))
            {
                if (key != null)
                {
                    serviceInstalled = true;
                    if (key.GetValue("Start") is int s)
                    {
                        serviceStart = s;
                    }
                }
            }

            int optInPref = -1;
            using (var key = Registry.LocalMachine.OpenSubKey(NvControlPanelRegPath))
            {
                if (key?.GetValue(NvOptInValName) is int opt)
                {
                    optInPref = opt;
                }
            }

            bool sentinelActive = false;
            using (var key = Registry.LocalMachine.OpenSubKey(AegisStatePath))
            {
                sentinelActive = key?.GetValue(NvSentinelVal) is int val && val == 1;
            }

            bool isProtected = sentinelActive;

            string details;
            if (!serviceInstalled && optInPref == -1)
            {
                details = "NVIDIA Telemetry: Not installed (NVIDIA service absent)";
            }
            else
            {
                string svcStatus = serviceStart switch
                {
                    4 => "Disabled (4)",
                    2 => "Automatic (2)",
                    3 => "Manual (3)",
                    _ => $"Unknown ({serviceStart})"
                };

                string optStatus = optInPref switch
                {
                    0 => "Opted Out (0)",
                    1 => "Opted In (1)",
                    _ => "Not found"
                };

                details = $"NvTelemetryContainer: {svcStatus} | OptIn: {optStatus}";
            }

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking NVIDIA telemetry status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                var messages = new List<string>();

                // Step 1: Backup registry values
                try
                {
                    using var testKey = Registry.LocalMachine.OpenSubKey(NvServiceRegPath);
                    if (testKey != null)
                    {
                        BackupManager.SaveValue(NvServiceRegPath, "Start");
                    }
                }
                catch { }

                try
                {
                    using var testKey = Registry.LocalMachine.OpenSubKey(NvControlPanelRegPath);
                    if (testKey != null)
                    {
                        BackupManager.SaveValue(NvControlPanelRegPath, NvOptInValName);
                    }
                }
                catch { }

                // Step 2: Stop and disable NvTelemetryContainer service
                bool serviceFound = false;
                try
                {
                    using var sc = new ServiceController(NvServiceName);
                    serviceFound = true;
                    if (sc.Status == ServiceControllerStatus.Running || sc.Status == ServiceControllerStatus.StartPending)
                    {
                        sc.Stop();
                        try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15)); } catch { }
                    }
                }
                catch (InvalidOperationException)
                {
                    serviceFound = false;
                }

                if (serviceFound)
                {
                    using var sKey = Registry.LocalMachine.OpenSubKey(NvServiceRegPath, writable: true);
                    if (sKey != null)
                    {
                        sKey.SetValue("Start", 4, RegistryValueKind.DWord);
                        messages.Add("NvTelemetryContainer stopped & set to Disabled (Start=4)");
                    }
                }
                else
                {
                    messages.Add("NvTelemetryContainer: Not installed (skipped)");
                }

                // Step 3: Set OptInOrOutPreference = 0 in NvControlPanel2
                try
                {
                    using var cpKey = Registry.LocalMachine.CreateSubKey(NvControlPanelRegPath, writable: true);
                    if (cpKey != null)
                    {
                        cpKey.SetValue(NvOptInValName, 0, RegistryValueKind.DWord);
                        messages.Add("OptInOrOutPreference set to 0 (Opted Out)");
                    }
                }
                catch
                {
                    messages.Add("NvControlPanel2 registry: Not found (skipped)");
                }

                // Step 4: Disable NVIDIA scheduled tasks
                int tasksDisabled = 0;
                var (qCode, qOut, _) = ProcessRunner.Run("schtasks.exe", "/Query /FO CSV /NH", 15000);
                if (qCode == 0 && !string.IsNullOrWhiteSpace(qOut))
                {
                    using var reader = new StringReader(qOut);
                    string? line;
                    while ((line = reader.ReadLine()) != null)
                    {
                        foreach (var pattern in NvTaskPatterns)
                        {
                            if (line.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                            {
                                string taskName = ExtractTaskNameFromCsvLine(line);
                                if (!string.IsNullOrWhiteSpace(taskName))
                                {
                                    var (dCode, _, _) = ProcessRunner.Run("schtasks.exe", $"/Change /TN \"{taskName}\" /Disable", 10000);
                                    if (dCode == 0)
                                    {
                                        tasksDisabled++;
                                    }
                                }
                            }
                        }
                    }
                }

                if (tasksDisabled > 0)
                {
                    messages.Add($"{tasksDisabled} NVIDIA scheduled tasks disabled");
                }

                // Step 5: Mark Aegis State Sentinel
                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.SetValue(NvSentinelVal, 1, RegistryValueKind.DWord);
                }

                return ProtectionResult.Ok($"NVIDIA telemetry disabled. {string.Join("; ", messages)}");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied modifying NVIDIA services or registry. Administrator privileges required.", ex);
            }
            catch (InvalidOperationException ex)
            {
                return ProtectionResult.Fail($"NVIDIA service interaction failed: {ex.Message}", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error disabling NVIDIA telemetry: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Restore service Start value
                try
                {
                    BackupManager.RestoreValue(NvServiceRegPath, "Start");
                    using var sKey = Registry.LocalMachine.OpenSubKey(NvServiceRegPath);
                    if (sKey?.GetValue("Start") is int startVal && (startVal == 2 || startVal == 3))
                    {
                        using var sc = new ServiceController(NvServiceName);
                        if (sc.Status == ServiceControllerStatus.Stopped)
                        {
                            sc.Start();
                            try { sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(15)); } catch { }
                        }
                    }
                }
                catch { }

                // Step 2: Restore OptInOrOutPreference
                try
                {
                    BackupManager.RestoreValue(NvControlPanelRegPath, NvOptInValName);
                }
                catch { }

                // Step 3: Re-enable scheduled tasks
                try
                {
                    var (qCode, qOut, _) = ProcessRunner.Run("schtasks.exe", "/Query /FO CSV /NH", 15000);
                    if (qCode == 0 && !string.IsNullOrWhiteSpace(qOut))
                    {
                        using var reader = new StringReader(qOut);
                        string? line;
                        while ((line = reader.ReadLine()) != null)
                        {
                            foreach (var pattern in NvTaskPatterns)
                            {
                                if (line.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                                {
                                    string taskName = ExtractTaskNameFromCsvLine(line);
                                    if (!string.IsNullOrWhiteSpace(taskName))
                                    {
                                        ProcessRunner.Run("schtasks.exe", $"/Change /TN \"{taskName}\" /Enable", 10000);
                                    }
                                }
                            }
                        }
                    }
                }
                catch { }

                // Step 4: Remove sentinel
                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.DeleteValue(NvSentinelVal, throwOnMissingValue: false);
                }

                return ProtectionResult.Ok("NVIDIA telemetry services restored to previous state.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied reverting NVIDIA services or registry. Administrator privileges required.", ex);
            }
            catch (InvalidOperationException ex)
            {
                return ProtectionResult.Fail($"NVIDIA service interaction failed: {ex.Message}", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting NVIDIA telemetry: {ex.Message}", ex);
            }
        });
    }

    private static string ExtractTaskNameFromCsvLine(string csvLine)
    {
        if (string.IsNullOrWhiteSpace(csvLine)) return string.Empty;

        if (csvLine.StartsWith("\""))
        {
            int nextQuote = csvLine.IndexOf('"', 1);
            if (nextQuote > 1)
            {
                return csvLine.Substring(1, nextQuote - 1);
            }
        }

        int firstComma = csvLine.IndexOf(',');
        return firstComma > 0 ? csvLine.Substring(0, firstComma) : csvLine;
    }
}

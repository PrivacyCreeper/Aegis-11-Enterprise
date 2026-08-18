namespace AegisUI.Core.Protections;

public class ScheduledTasksProtection : IProtection
{
    private static readonly string[] TargetTasks =
    {
        @"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
        @"\Microsoft\Windows\Application Experience\ProgramDataUpdater",
        @"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
        @"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip",
        @"\Microsoft\Windows\Customer Experience Improvement Program\KernelCeipTask",
        @"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector",
        @"\Microsoft\Windows\Windows Error Reporting\QueueReporting",
        @"\Microsoft\Windows\Feedback\Siuf\DmClient",
        @"\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload"
    };

    public string Id => "telemetry_scheduled_tasks";
    public string Name => "Disable CEIP & Diagnostic Scheduled Tasks";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            var detailsList = new List<string>();
            bool allFoundDisabled = true;
            int foundCount = 0;

            foreach (var taskPath in TargetTasks)
            {
                string taskName = GetTaskLeafName(taskPath);
                var (exitCode, stdout, _) = ProcessRunner.Run("schtasks.exe", $"/Query /TN \"{taskPath}\" /FO CSV /NH", 15000);

                if (exitCode != 0 || string.IsNullOrWhiteSpace(stdout))
                {
                    detailsList.Add($"{taskName}: Not Found");
                    continue;
                }

                foundCount++;
                bool isDisabled = stdout.IndexOf("Disabled", StringComparison.OrdinalIgnoreCase) >= 0;

                if (isDisabled)
                {
                    detailsList.Add($"{taskName}: Disabled");
                }
                else
                {
                    detailsList.Add($"{taskName}: Ready/Running");
                    allFoundDisabled = false;
                }
            }

            if (foundCount == 0)
            {
                return new ProtectionStatus(true, "No targeted CEIP or diagnostic tasks exist on this system.");
            }

            string details = string.Join(", ", detailsList);
            return new ProtectionStatus(allFoundDisabled, details);
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error querying scheduled tasks: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                var messages = new List<string>();
                int disabledCount = 0;

                foreach (var taskPath in TargetTasks)
                {
                    string taskName = GetTaskLeafName(taskPath);
                    var (exitCode, _, stderr) = ProcessRunner.Run("schtasks.exe", $"/Change /TN \"{taskPath}\" /Disable", 15000);

                    if (exitCode == 0)
                    {
                        messages.Add($"{taskName}: Disabled");
                        disabledCount++;
                    }
                    else if (stderr.Contains("cannot find", StringComparison.OrdinalIgnoreCase) ||
                             stderr.Contains("does not exist", StringComparison.OrdinalIgnoreCase))
                    {
                        messages.Add($"{taskName}: Skipped (not found)");
                    }
                    else
                    {
                        messages.Add($"{taskName}: Failed ({stderr.Trim()})");
                    }
                }

                return ProtectionResult.Ok($"Diagnostic scheduled tasks disabled ({disabledCount}/{TargetTasks.Length} processed): {string.Join("; ", messages)}.");
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error disabling scheduled tasks: {ex.Message}", ex);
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
                int enabledCount = 0;

                foreach (var taskPath in TargetTasks)
                {
                    string taskName = GetTaskLeafName(taskPath);
                    var (exitCode, _, stderr) = ProcessRunner.Run("schtasks.exe", $"/Change /TN \"{taskPath}\" /Enable", 15000);

                    if (exitCode == 0)
                    {
                        messages.Add($"{taskName}: Enabled");
                        enabledCount++;
                    }
                    else if (stderr.Contains("cannot find", StringComparison.OrdinalIgnoreCase) ||
                             stderr.Contains("does not exist", StringComparison.OrdinalIgnoreCase))
                    {
                        messages.Add($"{taskName}: Skipped (not found)");
                    }
                    else
                    {
                        messages.Add($"{taskName}: Failed ({stderr.Trim()})");
                    }
                }

                return ProtectionResult.Ok($"Diagnostic scheduled tasks reverted ({enabledCount}/{TargetTasks.Length} restored): {string.Join("; ", messages)}.");
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting scheduled tasks: {ex.Message}", ex);
            }
        });
    }

    private static string GetTaskLeafName(string fullPath)
    {
        int lastSlash = fullPath.LastIndexOf('\\');
        return lastSlash >= 0 ? fullPath.Substring(lastSlash + 1) : fullPath;
    }
}

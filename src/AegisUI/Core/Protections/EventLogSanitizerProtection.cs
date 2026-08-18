using System.Diagnostics;
using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class EventLogSanitizerProtection : IProtection
{
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string SentinelVal = "EventLogsSanitized";

    private static readonly string[] TargetLogs =
    {
        "Security",
        "System",
        "Application",
        "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-Sysmon/Operational",
        "Microsoft-Windows-TaskScheduler/Operational",
        "Microsoft-Windows-Windows Defender/Operational"
    };

    public string Id => "forensics_event_logs";
    public string Name => "Windows Security & System Event Log Forensic Sanitizer";
    public string RiskLevel => "MEDIUM";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
            {
                bool sanitized = false;
                using (var key = Registry.LocalMachine.OpenSubKey(AegisStatePath))
                {
                    sanitized = key?.GetValue(SentinelVal) is int v && v == 1;
                }

                string details = sanitized
                    ? "Event logs: Sanitized (Security, System, PowerShell logs purged) ✓"
                    : "Event logs: Retaining forensic history. Run Apply to sanitize.";

                return new ProtectionStatus(sanitized, details);
            });
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking event log status: {ex.Message}");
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
                    int clearedCount = 0;

                    foreach (var logName in TargetLogs)
                    {
                        var (code, _, _) = ProcessRunner.Run("wevtutil.exe", $"cl \"{logName}\"", 10000);
                        if (code == 0)
                        {
                            clearedCount++;
                        }
                    }
                    messages.Add($"{clearedCount}/{TargetLogs.Length} event log channels cleared");

                    using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.SetValue(SentinelVal, 1, RegistryValueKind.DWord);
                    }

                    return ProtectionResult.Ok(
                        "Windows forensic event logs purged (TrustedInstaller privilege): " + string.Join("; ", messages));
                });
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Failed sanitizing event logs: {ex.Message}", ex);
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
                    using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.DeleteValue(SentinelVal, throwOnMissingValue: false);
                    }

                    return ProtectionResult.Ok("Event log sanitizer state reset. Future events will accumulate normally.");
                });
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Failed resetting event log state: {ex.Message}", ex);
            }
        });
    }
}

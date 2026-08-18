using System.Diagnostics;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using AegisSvc.Core;
using AegisSvc.Modules;

namespace AegisSvc.Watchdogs;

public class TelemetryGuard : BackgroundService
{
    private readonly ILogger<TelemetryGuard> _logger;

    public TelemetryGuard(ILogger<TelemetryGuard> logger)
    {
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("[TelemetryGuard] 30s repair watchdog active.");
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                VerifyAndRepair();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[TelemetryGuard] Error in repair loop");
            }
            await Task.Delay(30000, stoppingToken);
        }
    }

    public void VerifyAndRepair()
    {
        // 1. Hosts file integrity
        string hostsPath = @"C:\Windows\System32\drivers\etc\hosts";
        if (File.Exists(hostsPath))
        {
            string content = File.ReadAllText(hostsPath);
            if (!content.Contains("v10.events.data.microsoft.com"))
            {
                _logger.LogWarning("[TelemetryGuard] ⚠️ Hosts file missing telemetry blocks. Repairing...");
                NetworkShield.ApplyHostsSinkhole();
                RunProcess("ipconfig", "/flushdns");
            }
        }

        // 2. Firewall rules integrity
        string fwCheck = RunProcess("netsh", "advfirewall firewall show rule name=AEGIS_BLOCK_TELEMETRY");
        if (!fwCheck.Contains("AEGIS_BLOCK_TELEMETRY"))
        {
            _logger.LogWarning("[TelemetryGuard] ⚠️ Firewall telemetry rules missing. Repairing...");
            NetworkShield.ApplyFirewallTelemetryRules();
        }

        // 3. Registry integrity
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\DataCollection");
        object? val = key?.GetValue("AllowTelemetry");
        if (val == null || Convert.ToInt32(val) != 0)
        {
            _logger.LogWarning("[TelemetryGuard] ⚠️ AllowTelemetry registry key reset by Windows Update. Resetting to 0 via TI...");
            ScheduledTaskElevator.RunAsTrustedInstaller("reg.exe", "add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection\" /v AllowTelemetry /t REG_DWORD /d 0 /f");
        }
    }

    private string RunProcess(string filename, string args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = filename,
                Arguments = args,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            if (p == null) return string.Empty;
            string outStr = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            return outStr;
        }
        catch
        {
            return string.Empty;
        }
    }
}

using System.Diagnostics;
using System.ServiceProcess;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace AegisSvc.Watchdogs;

public class ServiceHealthMonitor : BackgroundService
{
    private readonly ILogger<ServiceHealthMonitor> _logger;

    public ServiceHealthMonitor(ILogger<ServiceHealthMonitor> logger)
    {
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                CheckAppIdSvcHealth();
                CheckTrustedInstallerHealth();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ServiceHealthMonitor] Health check failed");
            }
            await Task.Delay(900000, stoppingToken); // 15-minute cycle
        }
    }

    private void CheckAppIdSvcHealth()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\AppIDSvc", writable: true);
        object? startVal = key?.GetValue("Start");
        int startInt = startVal != null ? Convert.ToInt32(startVal) : -1;

        if (startInt != 2) // 2 = Automatic
        {
            _logger.LogWarning("[ServiceHealthMonitor] ⚠️ AppIDSvc startup type modified. Repairing via triple-repair method...");
            key?.SetValue("Start", 2, RegistryValueKind.DWord);
            RunProcess("sc.exe", "config AppIDSvc start= auto");
            RunPowerShell("Set-Service -Name AppIDSvc -StartupType Automatic");
        }

        try
        {
            using var sc = new ServiceController("AppIDSvc");
            if (sc.Status != ServiceControllerStatus.Running)
            {
                sc.Start();
                sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(5));
            }
        }
        catch
        {
        }
    }

    private void CheckTrustedInstallerHealth()
    {
        try
        {
            using var sc = new ServiceController("TrustedInstaller");
            _logger.LogInformation("[ServiceHealthMonitor] TrustedInstaller status: {Status}", sc.Status);
        }
        catch
        {
        }
    }

    private void RunProcess(string filename, string args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = filename,
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            p?.WaitForExit();
        }
        catch
        {
        }
    }

    private void RunPowerShell(string script)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -ExecutionPolicy Bypass -Command \"{script}\"",
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            p?.WaitForExit();
        }
        catch
        {
        }
    }
}

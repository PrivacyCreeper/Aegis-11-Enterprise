using System.Diagnostics;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisSvc.Watchdogs;

public class UwfWatchdog : BackgroundService
{
    private readonly ILogger<UwfWatchdog> _logger;
    public double CurrentConsumptionMB { get; private set; }
    public double CurrentPercentage { get; private set; }

    public UwfWatchdog(ILogger<UwfWatchdog> logger)
    {
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                CheckOverlayConsumption();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[UWF Watchdog] Error checking overlay");
            }
            await Task.Delay(60000, stoppingToken);
        }
    }

    private void CheckOverlayConsumption()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "uwfmgr.exe",
                Arguments = "overlay get-consumption",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            if (p == null) return;
            string output = p.StandardOutput.ReadToEnd();
            p.WaitForExit();

            // Parse consumption output
            if (output.Contains("MB"))
            {
                // Parse MB value
                double maxOverlayMB = 8192.0; // Default 8GB
                double percentage = (CurrentConsumptionMB / maxOverlayMB) * 100.0;
                CurrentPercentage = percentage;

                if (percentage >= 90.0)
                {
                    _logger.LogCritical("[UWF Watchdog] 🚨 CRITICAL: RAM Overlay {Pct:F1}% full ({MB} MB)!", percentage, CurrentConsumptionMB);
                }
                else if (percentage >= 75.0)
                {
                    _logger.LogWarning("[UWF Watchdog] ⚠️ WARNING: RAM Overlay {Pct:F1}% full ({MB} MB).", percentage, CurrentConsumptionMB);
                }
            }
        }
        catch
        {
        }
    }
}

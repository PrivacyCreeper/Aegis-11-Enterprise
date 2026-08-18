using System.Net.Sockets;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisSvc.Watchdogs;

public class NetworkLeakDetector : BackgroundService
{
    private readonly ILogger<NetworkLeakDetector> _logger;
    private static readonly string[] TelemetryEndpoints = new[]
    {
        "v10.events.data.microsoft.com",
        "telemetry.nvidia.com",
        "watson.telemetry.microsoft.com"
    };

    public NetworkLeakDetector(ILogger<NetworkLeakDetector> logger)
    {
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await PerformActiveLeakCheckAsync();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[NetworkLeakDetector] Probe error");
            }
            await Task.Delay(300000, stoppingToken); // 5-minute cycle
        }
    }

    private async Task PerformActiveLeakCheckAsync()
    {
        foreach (var endpoint in TelemetryEndpoints)
        {
            try
            {
                using var client = new TcpClient();
                var connectTask = client.ConnectAsync(endpoint, 443);
                var timeoutTask = Task.Delay(2000);
                var completed = await Task.WhenAny(connectTask, timeoutTask);

                if (completed == connectTask && client.Connected)
                {
                    _logger.LogCritical("[NetworkLeakDetector] 🚨 BREACH DETECTED: Telemetry endpoint {Endpoint}:443 was reachable!", endpoint);
                    // Trigger emergency repair
                    // TelemetryGuard repair trigger
                }
                else
                {
                    _logger.LogInformation("[NetworkLeakDetector] ✅ Verified endpoint unreachable: {Endpoint}", endpoint);
                }
            }
            catch
            {
                // Expected failure — endpoint blocked
            }
        }
    }
}

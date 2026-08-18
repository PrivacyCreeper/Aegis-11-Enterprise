using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using AegisSvc.Core;

namespace AegisSvc.Watchdogs;

public class TrafficChaffing : BackgroundService
{
    private readonly ILogger<TrafficChaffing> _logger;
    private static readonly HttpClient HttpClient = new();
    private static readonly string[] Targets = new[]
    {
        "https://www.wikipedia.org",
        "https://archive.org",
        "https://www.eff.org",
        "https://www.debian.org",
        "https://www.iana.org",
        "https://www.rfc-editor.org"
    };

    private static readonly string[] UserAgents = new[]
    {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15"
    };

    public TrafficChaffing(ILogger<TrafficChaffing> logger)
    {
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (AegisConfiguration.Load().TrafficChaffingEnabled && VpnEnforcer.IsAnyVpnConnected())
                {
                    string url = Targets[Random.Shared.Next(Targets.Length)];
                    string ua = UserAgents[Random.Shared.Next(UserAgents.Length)];

                    using var request = new HttpRequestMessage(HttpMethod.Head, url);
                    request.Headers.Add("User-Agent", ua);

                    var response = await HttpClient.SendAsync(request, stoppingToken);
                    _logger.LogDebug("[TrafficChaffing] Sent decoy request to {Url} (Status: {Status})", url, response.StatusCode);
                }
            }
            catch
            {
            }

            int delaySeconds = Random.Shared.Next(8, 46);
            await Task.Delay(delaySeconds * 1000, stoppingToken);
        }
    }
}

using System.Diagnostics.Eventing.Reader;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AegisSvc.Watchdogs;

public class AsrEventWatcher : BackgroundService
{
    private readonly ILogger<AsrEventWatcher> _logger;
    private EventLogWatcher? _watcher;
    public static List<string> FlaggedViolations { get; } = new();

    public AsrEventWatcher(ILogger<AsrEventWatcher> logger)
    {
        _logger = logger;
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            var query = new EventLogQuery("Microsoft-Windows-Windows Defender/Operational", PathType.LogName, "*[System[(EventID=1121 or EventID=1122)]]");
            _watcher = new EventLogWatcher(query);
            _watcher.EventRecordWritten += (sender, eventArgs) =>
            {
                if (eventArgs.EventRecord != null)
                {
                    string msg = eventArgs.EventRecord.FormatDescription() ?? "ASR Event Fired";
                    _logger.LogWarning("[ASR Event] Flagged: {Msg}", msg);
                    lock (FlaggedViolations)
                    {
                        FlaggedViolations.Add(msg);
                    }
                }
            };
            _watcher.Enabled = true;
            _logger.LogInformation("[AsrEventWatcher] Real-time ASR event watcher active.");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[AsrEventWatcher] Could not subscribe to Defender event log.");
        }

        return Task.CompletedTask;
    }
}

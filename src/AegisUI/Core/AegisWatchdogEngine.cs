using Microsoft.Win32;
using AegisUI.ViewModels;

namespace AegisUI.Core;

public class AegisWatchdogEngine : IDisposable
{
    private readonly UnifiedMainViewModel _vm;
    private readonly CancellationTokenSource _cts = new();
    private bool _isRunning;

    private static readonly Dictionary<string, string> SentinelMap = new()
    {
        ["antirat_defender_tamper"] = "TamperProtectionChecked",
        ["network_vpn_killswitch"] = "VpnKillSwitchEnabled",
        ["kernel_lsass_ppl"] = "LsassPplEnabled"
    };

    public AegisWatchdogEngine(UnifiedMainViewModel vm)
    {
        _vm = vm;
    }

    public void Start()
    {
        if (_isRunning) return;
        _isRunning = true;
        _ = Task.Run(() => WatchdogLoopAsync(_cts.Token));
    }

    private async Task WatchdogLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var criticalIds = new[]
                {
                    "antirat_defender_tamper",
                    "network_vpn_killswitch",
                    "kernel_lsass_ppl"
                };

                foreach (var id in criticalIds)
                {
                    if (ct.IsCancellationRequested) break;
                    var prot = ProtectionRegistry.GetById(id);
                    if (prot == null) continue;

                    bool wasApplied = CheckSentinel(prot.Id);
                    if (!wasApplied)
                    {
                        // Protection was never applied by Aegis; do not raise regression false positives
                        continue;
                    }

                    var status = await Task.Run(() => prot.CheckStatus(), ct);
                    if (!status.IsActive)
                    {
                        _vm.StatusBarText = $"⚠️ WATCHDOG REGRESSION ALERT: {prot.Name} is no longer active! {status.Details}";
                    }
                }

                await Task.Delay(30000, ct);
            }
            catch (OperationCanceledException) { break; }
            catch { await Task.Delay(5000, ct); }
        }
    }

    private static bool CheckSentinel(string protectionId)
    {
        if (!SentinelMap.TryGetValue(protectionId, out var sentinelKey))
            return false;

        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Aegis11\State");
            return key?.GetValue(sentinelKey) is int v && v == 1;
        }
        catch
        {
            return false;
        }
    }

    public void Stop() => _cts.Cancel();

    public void Dispose()
    {
        _cts.Cancel();
        _cts.Dispose();
    }
}

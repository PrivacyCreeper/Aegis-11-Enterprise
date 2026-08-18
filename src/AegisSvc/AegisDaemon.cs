using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using AegisSvc.Boot;
using AegisSvc.Core;
using AegisSvc.Modules;

namespace AegisSvc;

/// <summary>
/// Main Aegis background service daemon.
/// Responsible for:
///   1. Installation lockout + DACL hardening at startup
///   2. Full 9-step boot anonymization sequence
///   3. Apply-once protection modules (disk, dosvc, debloat)
///   4. Keeping the daemon alive while watchdogs run as separate BackgroundServices
/// </summary>
public class AegisDaemon : BackgroundService
{
    private readonly ILogger<AegisDaemon> _logger;

    public AegisDaemon(ILogger<AegisDaemon> logger)
    {
        _logger = logger;
    }

    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        _logger.LogInformation("[Daemon] 🛡️ AegisSvc v4.3 Daemon Starting...");

        // ── Phase 1: Self-protection (must be first) ──
        _logger.LogInformation("[Daemon] Phase 1: Applying installation lockout & service DACL hardening...");
        InstallationLockout.LockDirectory();
        ServiceDaclHardener.HardenServiceDacl();

        // ── Phase 2: Binary integrity check ──
        bool integrityOk = IntegrityChecker.VerifyBinarySignatures();
        if (!integrityOk)
        {
            _logger.LogCritical("[Daemon] ⚠️ Binary signature verification FAILED — possible tampering detected.");
            // We do NOT exit — WDAC policy is the hard enforcement layer.
            // We continue running to maintain protection layers.
        }

        // ── Phase 3: Disk amnesic protection (apply before boot sequence) ──
        _logger.LogInformation("[Daemon] Phase 3: Applying Disk Amnesic Shield...");
        try
        {
            DiskShield.DisableHibernation();
            DiskShield.EnablePagefileWipeOnShutdown();
            DiskShield.ClearSrumDatabase();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[Daemon] Disk Shield error");
        }

        // ── Phase 4: Network baseline (before VPN enforcer starts) ──
        _logger.LogInformation("[Daemon] Phase 4: Applying Network Shield baseline...");
        try
        {
            DoSvcShield.DisableDeliveryOptimizationP2P();
            LocationKill.ApplyLocationKill();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[Daemon] Network baseline error");
        }

        // ── Phase 5: Boot Anonymization Sequence (9 steps) ──
        _logger.LogInformation("[Daemon] Phase 5: Executing 9-Step Boot Anonymization Sequence...");
        try
        {
            await BootAnonymizer.ExecuteBootSequenceAsync(_logger, cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[Daemon] Boot sequence error");
        }

        // ── Phase 6: Telemetry kill (idempotent — re-apply every boot) ──
        _logger.LogInformation("[Daemon] Phase 6: Re-enforcing Telemetry Kill layers...");
        try
        {
            TelemetryKill.ApplyTelemetryKill();
            NetworkShield.ApplyNetworkShield();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[Daemon] Telemetry/Network enforcement error");
        }

        _logger.LogInformation("[Daemon] ✅ All startup protection phases complete. Handing off to watchdogs.");
        await base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("[Daemon] 🟢 AegisSvc Protection Active & Running. All watchdogs online.");

        // Daemon stays alive while all BackgroundService watchdogs run.
        // This loop just keeps the service alive — the real work is in the watchdogs.
        while (!stoppingToken.IsCancellationRequested)
        {
            await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken);
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        _logger.LogInformation("[Daemon] 🔴 AegisSvc Stopping — protection layers deactivating...");
        await base.StopAsync(cancellationToken);
    }
}

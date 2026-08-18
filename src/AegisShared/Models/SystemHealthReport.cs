namespace AegisShared.Models;

/// <summary>
/// Complete system health snapshot returned by the 38-point audit command.
/// Also used for live status polling by SystemStatusViewModel.
/// </summary>
public class SystemHealthReport
{
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;

    // ── Audit Results ──
    public List<AuditResult> AuditResults { get; set; } = new();
    public int TotalPassed { get; set; }
    public int TotalFailed { get; set; }

    // ── VPN Status ──
    public bool VpnConnected { get; set; }
    public string ActiveVpnProvider { get; set; } = "None";
    public bool VpnKillSwitchArmed { get; set; }

    // ── Captive Portal Status ──
    public bool CaptivePortalActive { get; set; }
    public int CaptivePortalRemainingSeconds { get; set; }

    // ── UWF Overlay Status ──
    public double UwfOverlayConsumptionMB { get; set; }
    public double UwfOverlayPercentage { get; set; }
    public bool UwfActive { get; set; }

    // ── Location Spoof Status ──
    public string ActiveLocationPreset { get; set; } = "Reykjavík, Iceland 🇮🇸";
    public bool LocationServiceDisabled { get; set; }

    // ── Daemon Status ──
    public bool DaemonRunning { get; set; } = true;
    public string DaemonVersion { get; set; } = "4.3";
}

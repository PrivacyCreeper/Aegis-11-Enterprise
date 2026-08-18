namespace AegisShared.Models;

public enum RiskLevel
{
    Safe,       // Green - Safe for daily PC usage, zero side effects
    Moderate,   // Yellow - May affect specific apps (e.g. video calls with WebRTC block)
    High        // Red - Advanced kernel / hardware / RAM overlay, OFF by default
}

public class ProtectionItem
{
    public string Id { get; set; } = "";
    public string Category { get; set; } = "";
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public RiskLevel Risk { get; set; } = RiskLevel.Safe;
    public string Warning { get; set; } = "";
    public bool DefaultOff { get; set; } = false;
    public bool RequiresRestart { get; set; } = false;
    public bool RequiresSystemRestore { get; set; } = false;

    public string RiskBadge => Risk switch
    {
        RiskLevel.Safe => "🟢 SAFE",
        RiskLevel.Moderate => "🟡 CAUTION",
        RiskLevel.High => "🔴 HIGH RISK (OFF by default)",
        _ => "⚪ INFO"
    };

    public string RiskColor => Risk switch
    {
        RiskLevel.Safe => "#00FF66",
        RiskLevel.Moderate => "#FFCC00",
        RiskLevel.High => "#FF4444",
        _ => "#CCCCCC"
    };
}

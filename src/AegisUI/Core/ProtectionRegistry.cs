using AegisUI.Core.Protections;

namespace AegisUI.Core;

public enum ProtectionCategory
{
    Telemetry,
    Network,
    AntiForensics,
    Kernel,
    AntiRAT,
    Talon
}

public record CategorizedProtection(
    IProtection Protection,
    ProtectionCategory Category);

public static class ProtectionRegistry
{
    private static readonly IReadOnlyList<CategorizedProtection> _allProtections = BuildCatalog();

    public static IEnumerable<IProtection> GetAll()
        => _allProtections.Select(cp => cp.Protection);

    public static IEnumerable<IProtection> GetByCategory(ProtectionCategory category)
        => _allProtections
            .Where(cp => cp.Category == category)
            .Select(cp => cp.Protection);

    public static IProtection? GetById(string id)
        => _allProtections
            .Select(cp => cp.Protection)
            .FirstOrDefault(p => string.Equals(p.Id, id, StringComparison.OrdinalIgnoreCase));

    public static IReadOnlyList<CategorizedProtection> GetAllCategorized()
        => _allProtections;

    public static int TotalCount => _allProtections.Count;

    public static IEnumerable<ProtectionCategory> GetCategories()
        => Enum.GetValues<ProtectionCategory>();

    private static IReadOnlyList<CategorizedProtection> BuildCatalog()
    {
        return new List<CategorizedProtection>
        {
            // TELEMETRY (9)
            new CategorizedProtection(new TelemetryProtection(), ProtectionCategory.Telemetry),
            new CategorizedProtection(new DiagTrackServiceProtection(), ProtectionCategory.Telemetry),
            new CategorizedProtection(new EtwAutologgerProtection(), ProtectionCategory.Telemetry),
            new CategorizedProtection(new ScheduledTasksProtection(), ProtectionCategory.Telemetry),
            new CategorizedProtection(new WerCortanaCopilotRecallProtection(), ProtectionCategory.Telemetry),
            new CategorizedProtection(new DeliveryOptimizationProtection(), ProtectionCategory.Telemetry),
            new CategorizedProtection(new TelemetryExpansionProtection(), ProtectionCategory.Telemetry),
            new CategorizedProtection(new ClipboardHistoryProtection(), ProtectionCategory.Telemetry),
            new CategorizedProtection(new ActivityHistoryProtection(), ProtectionCategory.Telemetry),

            // NETWORK (7)
            new CategorizedProtection(new LlmnrNetBiosProtection(), ProtectionCategory.Network),
            new CategorizedProtection(new WpadSmhnrProtection(), ProtectionCategory.Network),
            new CategorizedProtection(new IPv6Protection(), ProtectionCategory.Network),
            new CategorizedProtection(new DohProtection(), ProtectionCategory.Network),
            new CategorizedProtection(new WebRtcProtection(), ProtectionCategory.Network),
            new CategorizedProtection(new VpnKillSwitchProtection(), ProtectionCategory.Network),
            new CategorizedProtection(new DnsCachePurgeProtection(), ProtectionCategory.Network),

            // ANTIFORENSICS (7)
            new CategorizedProtection(new BamDamProtection(), ProtectionCategory.AntiForensics),
            new CategorizedProtection(new MachineGuidProtection(), ProtectionCategory.AntiForensics),
            new CategorizedProtection(new SrumProtection(), ProtectionCategory.AntiForensics),
            new CategorizedProtection(new HibernationProtection(), ProtectionCategory.AntiForensics),
            new CategorizedProtection(new EventLogSanitizerProtection(), ProtectionCategory.AntiForensics),
            new CategorizedProtection(new PrefetchCleanerProtection(), ProtectionCategory.AntiForensics),
            new CategorizedProtection(new WerDumpPurgeProtection(), ProtectionCategory.AntiForensics),

            // KERNEL (9)
            new CategorizedProtection(new LsassPplProtection(), ProtectionCategory.Kernel),
            new CategorizedProtection(new AsrRulesProtection(), ProtectionCategory.Kernel),
            new CategorizedProtection(new HvciProtection(), ProtectionCategory.Kernel),
            new CategorizedProtection(new WdacAuditProtection(), ProtectionCategory.Kernel),
            new CategorizedProtection(new NvidiaTelemetryProtection(), ProtectionCategory.Kernel),
            new CategorizedProtection(new UsbStorProtection(), ProtectionCategory.Kernel),
            new CategorizedProtection(new IntelMeLmsProtection(), ProtectionCategory.Kernel),
            new CategorizedProtection(new WpbtProtection(), ProtectionCategory.Kernel),
            new CategorizedProtection(new UwfProtection(), ProtectionCategory.Kernel),

            // ANTIRAT (8)
            new CategorizedProtection(new RemoteAccessLockdownProtection(), ProtectionCategory.AntiRAT),
            new CategorizedProtection(new ScriptEngineLockdownProtection(), ProtectionCategory.AntiRAT),
            new CategorizedProtection(new StartupIntegrityMonitor(), ProtectionCategory.AntiRAT),
            new CategorizedProtection(new SuspiciousProcessMonitor(), ProtectionCategory.AntiRAT),
            new CategorizedProtection(new BrowserCredentialProtection(), ProtectionCategory.AntiRAT),
            new CategorizedProtection(new DefenderTamperProtection(), ProtectionCategory.AntiRAT),
            new CategorizedProtection(new AppSelfProtection(), ProtectionCategory.AntiRAT),
            new CategorizedProtection(new WinRmLockdownProtection(), ProtectionCategory.AntiRAT),

            // TALON (3)
            new CategorizedProtection(new ConsumerFeaturesProtection(), ProtectionCategory.Talon),
            new CategorizedProtection(new WidgetsAndSuggestionsProtection(), ProtectionCategory.Talon),
            new CategorizedProtection(new SecurityUpdatesOnlyProtection(), ProtectionCategory.Talon),
        };
    }
}

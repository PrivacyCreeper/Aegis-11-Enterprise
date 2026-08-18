namespace AegisShared.Models;

public class VpnProvider
{
    public string Id { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string[] AdapterPatterns { get; set; } = Array.Empty<string>();
    public string[] ProcessNames { get; set; } = Array.Empty<string>();
    public int WireGuardPort { get; set; }
    public string? DnsIp { get; set; }
    public string? DohTemplate { get; set; }
    public string? InstallPath { get; set; }
    public bool SupportsWireGuard { get; set; }
}

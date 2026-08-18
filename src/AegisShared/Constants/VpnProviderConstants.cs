using AegisShared.Models;

namespace AegisShared.Constants;

public static class VpnProviderConstants
{
    public static readonly VpnProvider[] SupportedProviders = new[]
    {
        new VpnProvider
        {
            Id              = "MULLVAD",
            DisplayName     = "Mullvad VPN",
            AdapterPatterns = new[] { "Mullvad", "mullvad" },
            ProcessNames    = new[] { "mullvad-daemon", "mullvad" },
            WireGuardPort   = 51820,
            DnsIp           = "194.242.2.5",
            DohTemplate     = "https://extended.dns.mullvad.net/dns-query",
            InstallPath     = @"C:\Program Files\Mullvad VPN\mullvad-daemon.exe",
            SupportsWireGuard = true
        },
        new VpnProvider
        {
            Id              = "PROTONVPN",
            DisplayName     = "ProtonVPN",
            AdapterPatterns = new[] { "ProtonVPN", "protonvpn", "TAP-ProtonVPN" },
            ProcessNames    = new[] { "ProtonVPN", "ProtonVPN.Service" },
            WireGuardPort   = 51820,
            DnsIp           = "10.2.0.1",
            DohTemplate     = null,
            InstallPath     = @"C:\Program Files\Proton\VPN\ProtonVPN.exe",
            SupportsWireGuard = true
        },
        new VpnProvider
        {
            Id              = "CLOUDFLARE_WARP",
            DisplayName     = "Cloudflare WARP",
            AdapterPatterns = new[] { "CloudflareWARP", "Cloudflare WARP", "Warp" },
            ProcessNames    = new[] { "warp-svc", "Cloudflare WARP" },
            WireGuardPort   = 2408,
            DnsIp           = "1.1.1.1",
            DohTemplate     = "https://cloudflare-dns.com/dns-query",
            InstallPath     = @"C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe",
            SupportsWireGuard = true
        },
        new VpnProvider
        {
            Id              = "WIREGUARD_GENERIC",
            DisplayName     = "WireGuard (Generic)",
            AdapterPatterns = new[] { "WireGuard Tunnel", "wg0", "wg1", "wireguard" },
            ProcessNames    = new[] { "wireguard", "WireGuard" },
            WireGuardPort   = 51820,
            DnsIp           = null,
            DohTemplate     = null,
            InstallPath     = @"C:\Program Files\WireGuard\wireguard.exe",
            SupportsWireGuard = true
        },
        new VpnProvider
        {
            Id              = "EXPRESSVPN",
            DisplayName     = "ExpressVPN",
            AdapterPatterns = new[] { "ExpressVPN", "expressvpn", "ExpressVPN Tap" },
            ProcessNames    = new[] { "ExpressVPN", "expressvpnd" },
            WireGuardPort   = 1195,
            DnsIp           = null,
            DohTemplate     = null,
            InstallPath     = @"C:\Program Files (x86)\ExpressVPN\services\ExpressVPN.BrowserHelper.exe",
            SupportsWireGuard = false
        },
        new VpnProvider
        {
            Id              = "NORDVPN",
            DisplayName     = "NordVPN",
            AdapterPatterns = new[] { "NordVPN", "nordvpn", "NordLynx" },
            ProcessNames    = new[] { "nordvpn-service", "NordVPN" },
            WireGuardPort   = 51820,
            DnsIp           = "103.86.96.100",
            DohTemplate     = null,
            InstallPath     = @"C:\Program Files\NordVPN\nordvpn-service.exe",
            SupportsWireGuard = true
        },
        new VpnProvider
        {
            Id              = "IVPN",
            DisplayName     = "IVPN",
            AdapterPatterns = new[] { "IVPN", "ivpn" },
            ProcessNames    = new[] { "IVPN Service", "ivpnd" },
            WireGuardPort   = 51820,
            DnsIp           = "10.0.254.1",
            DohTemplate     = null,
            InstallPath     = @"C:\Program Files\IVPN Client\ivpn-service.exe",
            SupportsWireGuard = true
        }
    };
}

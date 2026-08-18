using System.Diagnostics;
using Microsoft.Extensions.Logging;
using AegisShared.Models;

namespace AegisSvc.Boot;

public static class DnsShield
{
    public static async Task EnforceVpnAwareDnsAsync(
        VpnProvider? provider,
        ILogger logger,
        CancellationToken token)
    {
        if (provider == null)
        {
            await EnforcePublicDoHAsync(
                "194.242.2.5",
                "https://extended.dns.mullvad.net/dns-query",
                "Mullvad Extended (fallback)", logger);
            return;
        }

        switch (provider.Id)
        {
            case "MULLVAD":
                logger.LogInformation("[DNS] Mullvad WireGuard active — server DNS in use. No override needed.");
                break;

            case "PROTONVPN":
                SetAdapterDns("10.2.0.1", "10.2.0.2");
                logger.LogInformation("[DNS] ProtonVPN internal DNS set (10.2.0.1).");
                break;

            case "CLOUDFLARE_WARP":
                await EnforcePublicDoHAsync(
                    "1.1.1.1",
                    "https://cloudflare-dns.com/dns-query",
                    "Cloudflare WARP", logger);
                break;

            case "NORDVPN":
                SetAdapterDns("103.86.96.100", "103.86.99.100");
                logger.LogInformation("[DNS] NordVPN DNS set (103.86.96.100).");
                break;

            case "WIREGUARD_GENERIC":
            case "EXPRESSVPN":
            case "IVPN":
                logger.LogInformation($"[DNS] {provider.DisplayName} active — provider DNS in use. No override.");
                break;

            default:
                await EnforcePublicDoHAsync(
                    "194.242.2.5",
                    "https://extended.dns.mullvad.net/dns-query",
                    "Mullvad Extended (default fallback)", logger);
                break;
        }
    }

    private static async Task EnforcePublicDoHAsync(
        string ip, string template, string label, ILogger logger)
    {
        string[] cmds = new[]
        {
            $"dns add encryption server={ip} dohtemplate={template} autoupgrade=yes udpfallback=no"
        };
        foreach (var cmd in cmds) RunProcess("netsh", cmd);
        SetAdapterDns(ip);
        logger.LogInformation("[DNS] ✅ Public DoH enforced: {Label} ({IP})", label, ip);
        await Task.CompletedTask;
    }

    private static void SetAdapterDns(string primary, string secondary = "")
    {
        string addrs = string.IsNullOrEmpty(secondary)
            ? $"('{primary}')"
            : $"('{primary}', '{secondary}')";

        RunPowerShell(
            $"Get-NetAdapter | Where-Object {{$_.Status -eq 'Up'}} | Set-DnsClientServerAddress -ServerAddresses {addrs}");
    }

    public static bool VerifyDohBound()
    {
        var output = RunProcess("netsh", "dns show encryption");
        return output.Contains("mullvad.net") ||
               output.Contains("cloudflare-dns.com") ||
               output.Contains("1.1.1.1") ||
               output.Contains("103.86");
    }

    private static string RunProcess(string filename, string args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = filename,
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true
            };
            using var p = Process.Start(psi);
            if (p == null) return string.Empty;
            string outStr = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            return outStr;
        }
        catch
        {
            return string.Empty;
        }
    }

    private static void RunPowerShell(string script)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -ExecutionPolicy Bypass -Command \"{script}\"",
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            p?.WaitForExit();
        }
        catch
        {
        }
    }
}

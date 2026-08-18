using System.Diagnostics;
using System.Net.NetworkInformation;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using AegisShared.Constants;
using AegisShared.Models;
using AegisSvc.Boot;
using AegisSvc.Core;

namespace AegisSvc.Watchdogs;

public class VpnEnforcer : BackgroundService
{
    private readonly ILogger<VpnEnforcer> _logger;

    private const string KILL_SWITCH_RULE  = "AEGIS_VPN_KILLSWITCH";
    private const string VPN_ALLOW_RULE    = "AEGIS_VPN_ALLOW_PROCESS";
    private const string CAPTIVE_RULE      = "AEGIS_CAPTIVE_PORTAL_BYPASS";
    private const string LOOPBACK_RULE     = "AEGIS_ALLOW_LOOPBACK";
    private const string LAN_RULE          = "AEGIS_ALLOW_LAN";

    private const int MONITOR_INTERVAL_MS  = 3000;
    private const int CAPTIVE_TIMEOUT_SECS = 300;

    private bool _killSwitchEnabled = true;
    private bool _vpnWasConnected = false;
    private bool _captivePortalActive = false;
    private DateTime _captivePortalExpiry = DateTime.MinValue;
    private VpnProvider? _activeProvider = null;

    public VpnEnforcer(ILogger<VpnEnforcer> logger)
    {
        _logger = logger;
    }

    public static (bool connected, VpnProvider? provider) DetectActiveVpn()
    {
        var interfaces = NetworkInterface.GetAllNetworkInterfaces();

        foreach (var provider in VpnProviderConstants.SupportedProviders)
        {
            bool adapterFound = interfaces.Any(nic =>
                nic.OperationalStatus == OperationalStatus.Up &&
                provider.AdapterPatterns.Any(pattern =>
                    nic.Name.Contains(pattern, StringComparison.OrdinalIgnoreCase) ||
                    nic.Description.Contains(pattern, StringComparison.OrdinalIgnoreCase)));

            if (adapterFound)
                return (true, provider);
        }

        return (false, null);
    }

    public static bool IsAnyVpnConnected() => DetectActiveVpn().connected;

    protected override async Task ExecuteAsync(CancellationToken token)
    {
        _killSwitchEnabled = AegisConfiguration.Load().VpnKillSwitchEnabled;

        if (_killSwitchEnabled)
        {
            DeployKillSwitchArchitecture();
        }

        _logger.LogInformation("[VPN] Multi-provider enforcer active. Polling every 3s...");

        while (!token.IsCancellationRequested)
        {
            if (_captivePortalActive && DateTime.UtcNow >= _captivePortalExpiry)
            {
                _logger.LogInformation("[VPN] Captive Portal window expired. Re-arming kill switch.");
                await DeactivateCaptivePortalBypassAsync();
            }

            var (vpnNowConnected, currentProvider) = DetectActiveVpn();

            if (!vpnNowConnected && _vpnWasConnected)
            {
                _logger.LogWarning($"[VPN] 🚨 VPN DISCONNECTED ({_activeProvider?.DisplayName ?? "Unknown"})");

                if (_killSwitchEnabled && !_captivePortalActive)
                {
                    EngageKillSwitch();
                }
                _activeProvider = null;
            }
            else if (vpnNowConnected && !_vpnWasConnected)
            {
                _activeProvider = currentProvider;
                _logger.LogInformation($"[VPN] ✅ VPN connected: {currentProvider?.DisplayName}");

                if (_killSwitchEnabled)
                {
                    LiftKillSwitch(currentProvider!);
                }

                if (_captivePortalActive)
                {
                    await DeactivateCaptivePortalBypassAsync();
                }

                await DnsShield.EnforceVpnAwareDnsAsync(currentProvider!, _logger, token);
            }
            else if (vpnNowConnected && currentProvider?.Id != _activeProvider?.Id)
            {
                _activeProvider = currentProvider;
                _logger.LogInformation($"[VPN] Provider changed to: {currentProvider?.DisplayName}");
                LiftKillSwitch(currentProvider!);
                await DnsShield.EnforceVpnAwareDnsAsync(currentProvider!, _logger, token);
            }

            _vpnWasConnected = vpnNowConnected;
            await Task.Delay(MONITOR_INTERVAL_MS, token);
        }

        RemoveKillSwitchRules();
    }

    public async Task ActivateCaptivePortalBypassAsync()
    {
        if (_captivePortalActive)
        {
            _captivePortalExpiry = DateTime.UtcNow.AddSeconds(CAPTIVE_TIMEOUT_SECS);
            return;
        }

        _logger.LogWarning("[CAPTIVE] ⚠️ Captive Portal bypass ACTIVATING for 5 minutes...");
        _captivePortalActive  = true;
        _captivePortalExpiry  = DateTime.UtcNow.AddSeconds(CAPTIVE_TIMEOUT_SECS);

        RunProcess("netsh", $"advfirewall firewall set rule name=\"{KILL_SWITCH_RULE}\" new enable=no");

        RunProcess("netsh", $"advfirewall firewall add rule name=\"{CAPTIVE_RULE}\" dir=out action=allow protocol=TCP remoteport=80,443 enable=yes");
        RunProcess("netsh", $"advfirewall firewall add rule name=\"{CAPTIVE_RULE}_DNS\" dir=out action=allow protocol=UDP remoteport=53 enable=yes");

        await Task.CompletedTask;
    }

    public async Task DeactivateCaptivePortalBypassAsync()
    {
        if (!_captivePortalActive) return;

        _logger.LogInformation("[CAPTIVE] Re-arming kill switch. Captive portal window closed.");
        _captivePortalActive = false;

        RunProcess("netsh", $"advfirewall firewall delete rule name=\"{CAPTIVE_RULE}\"");
        RunProcess("netsh", $"advfirewall firewall delete rule name=\"{CAPTIVE_RULE}_DNS\"");

        var (vpnConnected, _) = DetectActiveVpn();
        if (!vpnConnected && _killSwitchEnabled)
        {
            EngageKillSwitch();
        }

        await Task.CompletedTask;
    }

    public static void DeployKillSwitchArchitectureStatic()
    {
        RunProcess("netsh", $"advfirewall firewall add rule name=\"{KILL_SWITCH_RULE}\" dir=out action=block profile=any enable=yes");
        RunProcess("netsh", $"advfirewall firewall add rule name=\"{LOOPBACK_RULE}\" dir=out action=allow remoteip=127.0.0.1 enable=yes");
        RunProcess("netsh", $"advfirewall firewall add rule name=\"{LAN_RULE}\" dir=out action=allow remoteip=192.168.0.0/16,10.0.0.0/8,172.16.0.0/12 enable=yes");
    }

    private void DeployKillSwitchArchitecture()
    {
        DeployKillSwitchArchitectureStatic();
        UpdateVpnAllowRule(null);
    }

    private void UpdateVpnAllowRule(VpnProvider? provider)
    {
        RunProcess("netsh", $"advfirewall firewall delete rule name=\"{VPN_ALLOW_RULE}\"");

        if (provider == null) return;

        string processPath = provider.InstallPath ?? "";
        string processArg  = string.IsNullOrEmpty(processPath) ? "" : $"program=\"{processPath}\"";

        RunProcess("netsh", $"advfirewall firewall add rule name=\"{VPN_ALLOW_RULE}\" dir=out action=allow protocol=UDP remoteport={provider.WireGuardPort} {processArg} enable=yes");
    }

    private void EngageKillSwitch()
    {
        RunProcess("netsh", $"advfirewall firewall set rule name=\"{KILL_SWITCH_RULE}\" new enable=yes");
        _logger.LogWarning("[VPN] 🔴 Kill switch ENGAGED — all outbound blocked.");
    }

    private void LiftKillSwitch(VpnProvider provider)
    {
        UpdateVpnAllowRule(provider);
        RunProcess("netsh", $"advfirewall firewall set rule name=\"{KILL_SWITCH_RULE}\" new enable=no");
        _logger.LogInformation($"[VPN] 🟢 Kill switch LIFTED — traffic via {provider.DisplayName}.");
    }

    private void RemoveKillSwitchRules()
    {
        foreach (var rule in new[] { KILL_SWITCH_RULE, VPN_ALLOW_RULE, CAPTIVE_RULE, $"{CAPTIVE_RULE}_DNS", LOOPBACK_RULE, LAN_RULE })
        {
            RunProcess("netsh", $"advfirewall firewall delete rule name=\"{rule}\"");
        }
    }

    private static void RunProcess(string filename, string args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = filename,
                Arguments = args,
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

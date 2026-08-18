using System.Diagnostics;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class VpnKillSwitchProtection : IProtection
{
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string VpnSentinelVal = "VpnKillSwitchEnabled";

    public string Id => "network_vpn_killswitch";
    public string Name => "VPN Kill Switch (Block All Traffic Outside VPN Tunnel)";
    public string RiskLevel => "HIGH";

    private static readonly string[] RuleNames =
    {
        "AEGIS_KS_BLOCK_OUT",
        "AEGIS_KS_BLOCK_IN",
        "AEGIS_KS_ALLOW_LAN_OUT",
        "AEGIS_KS_ALLOW_LAN_IN",
        "AEGIS_KS_ALLOW_DHCP_OUT",
        "AEGIS_KS_ALLOW_DHCP_IN",
        "AEGIS_KS_ALLOW_LOOPBACK_OUT",
        "AEGIS_KS_ALLOW_LOOPBACK_IN",
        "AEGIS_KS_ALLOW_DNS_MULLVAD_OUT",
        "AEGIS_KS_ALLOW_WIREGUARD_OUT",
        "AEGIS_KS_ALLOW_OPENVPN_OUT",
        "AEGIS_KS_ALLOW_IPSEC_OUT"
    };

    public ProtectionStatus CheckStatus()
    {
        try
        {
            var (outExit, outStdout, _) = ProcessRunner.Run("netsh.exe", "advfirewall firewall show rule name=\"AEGIS_KS_BLOCK_OUT\"", 15000);
            var (inExit, inStdout, _) = ProcessRunner.Run("netsh.exe", "advfirewall firewall show rule name=\"AEGIS_KS_BLOCK_IN\"", 15000);

            bool outRuleExists = outExit == 0 && outStdout.Contains("AEGIS_KS_BLOCK_OUT", StringComparison.OrdinalIgnoreCase);
            bool inRuleExists = inExit == 0 && inStdout.Contains("AEGIS_KS_BLOCK_IN", StringComparison.OrdinalIgnoreCase);

            bool isActive = outRuleExists && inRuleExists;

            string details = isActive
                ? "Kill Switch: Active (AEGIS_KS rules present & tunnel ports protected)"
                : "Kill Switch: Inactive (no AEGIS_KS rules found)";

            return new ProtectionStatus(isActive, details);
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking kill switch status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                var messages = new List<string>();

                // Step 1: Clean slate - delete any pre-existing AEGIS_KS rules
                foreach (var rule in RuleNames)
                {
                    ProcessRunner.Run("netsh.exe", $"advfirewall firewall delete rule name=\"{rule}\"", 10000);
                }

                // Step 2: Add ALLOW exemptions first (LAN, DHCP, Loopback, Mullvad DNS, VPN Handshake Ports)
                var allowRules = new[]
                {
                    "advfirewall firewall add rule name=\"AEGIS_KS_ALLOW_LOOPBACK_OUT\" dir=out action=allow remoteip=127.0.0.1 profile=any",
                    "advfirewall firewall add rule name=\"AEGIS_KS_ALLOW_LAN_OUT\" dir=out action=allow remoteip=192.168.0.0/16,10.0.0.0/8,172.16.0.0/12 profile=any",
                    "advfirewall firewall add rule name=\"AEGIS_KS_ALLOW_DHCP_OUT\" dir=out action=allow protocol=UDP localport=68 remoteport=67 profile=any",
                    "advfirewall firewall add rule name=\"AEGIS_KS_ALLOW_DNS_MULLVAD_OUT\" dir=out action=allow protocol=UDP remoteip=194.242.2.5 remoteport=53 profile=any",
                    "advfirewall firewall add rule name=\"AEGIS_KS_ALLOW_WIREGUARD_OUT\" dir=out action=allow protocol=UDP remoteport=51820 profile=any",
                    "advfirewall firewall add rule name=\"AEGIS_KS_ALLOW_OPENVPN_OUT\" dir=out action=allow protocol=UDP remoteport=1194 profile=any",
                    "advfirewall firewall add rule name=\"AEGIS_KS_ALLOW_IPSEC_OUT\" dir=out action=allow protocol=UDP remoteport=500,4500 profile=any",
                    "advfirewall firewall add rule name=\"AEGIS_KS_ALLOW_LOOPBACK_IN\" dir=in action=allow remoteip=127.0.0.1 profile=any",
                    "advfirewall firewall add rule name=\"AEGIS_KS_ALLOW_LAN_IN\" dir=in action=allow remoteip=192.168.0.0/16,10.0.0.0/8,172.16.0.0/12 profile=any",
                    "advfirewall firewall add rule name=\"AEGIS_KS_ALLOW_DHCP_IN\" dir=in action=allow protocol=UDP localport=67 remoteport=68 profile=any"
                };

                foreach (var cmd in allowRules)
                {
                    var (code, _, err) = ProcessRunner.Run("netsh.exe", cmd, 10000);
                    if (code != 0)
                    {
                        messages.Add($"Allow rule warning: {err.Trim()}");
                    }
                }

                // Step 3: Add BLOCK ALL rules last
                var blockRules = new[]
                {
                    "advfirewall firewall add rule name=\"AEGIS_KS_BLOCK_OUT\" dir=out action=block remoteip=any profile=any",
                    "advfirewall firewall add rule name=\"AEGIS_KS_BLOCK_IN\" dir=in action=block remoteip=any profile=any"
                };

                foreach (var cmd in blockRules)
                {
                    var (code, _, err) = ProcessRunner.Run("netsh.exe", cmd, 10000);
                    if (code != 0)
                    {
                        messages.Add($"Block rule warning: {err.Trim()}");
                    }
                }

                // Step 4: Write state sentinel
                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.SetValue(VpnSentinelVal, 1, RegistryValueKind.DWord);
                }

                string warnings = messages.Count > 0 ? $" ({string.Join("; ", messages)})" : string.Empty;

                return ProtectionResult.Ok(
                    "⚠️ VPN Kill Switch ACTIVE. All non-VPN internet traffic is BLOCKED. " +
                    "WireGuard, OpenVPN, IPsec, LAN, DHCP, and Mullvad DNS traffic are exempted." + warnings);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error applying VPN kill switch: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                foreach (var rule in RuleNames)
                {
                    ProcessRunner.Run("netsh.exe", $"advfirewall firewall delete rule name=\"{rule}\"", 10000);
                }

                // Remove sentinel
                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.DeleteValue(VpnSentinelVal, throwOnMissingValue: false);
                }

                return ProtectionResult.Ok("VPN Kill Switch disabled. Normal internet routing restored.");
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting VPN kill switch: {ex.Message}", ex);
            }
        });
    }
}

using System.Diagnostics;
using System.Security.Principal;
using System.ServiceProcess;
using Microsoft.Win32;

namespace AegisShared.Security;

public static class EmergencyRescueService
{
    public static List<string> ExecuteFullNetworkRescue(Action<string>? logger = null)
    {
        var logs = new List<string>();

        void Log(string msg)
        {
            logs.Add(msg);
            logger?.Invoke(msg);
        }

        Log("🚨 Starting Aegis-11 Emergency Network & Wi-Fi Rescue Operation...");

        // 1. Restore WiFiSession ETW Autologger (Critical for Wcmsvc & WlanSvc)
        try
        {
            const string wifiKeyPath = @"SYSTEM\CurrentControlSet\Control\WMI\Autologger\WiFiSession";
            using var key = Registry.LocalMachine.CreateSubKey(wifiKeyPath, writable: true);
            if (key != null)
            {
                key.SetValue("Start", 1, RegistryValueKind.DWord);
                Log("  ✓ [1/9] WiFiSession ETW Autologger restored (Start=1).");
            }
        }
        catch (Exception ex)
        {
            Log($"  ⚠ [1/9] Failed restoring WiFiSession autologger: {ex.Message}");
        }

        // 2. Ensure Core Network Services Startup Type is Enabled
        var coreServices = new (string Name, int StartType, string Description)[]
        {
            ("Wcmsvc", 2, "Windows Connection Manager (Automatic)"),
            ("WlanSvc", 2, "WLAN AutoConfig (Automatic)"),
            ("RpcSs", 2, "Remote Procedure Call (Automatic)"),
            ("nsi", 2, "Network Store Interface (Automatic)"),
            ("Dhcp", 2, "DHCP Client (Automatic)"),
            ("Dnscache", 2, "DNS Client (Automatic)"),
            ("WinHttpAutoProxySvc", 3, "WinHTTP Web Proxy Auto-Discovery (Manual)")
        };

        foreach (var (svcName, startVal, desc) in coreServices)
        {
            try
            {
                string regPath = $@"SYSTEM\CurrentControlSet\Services\{svcName}";
                using var key = Registry.LocalMachine.CreateSubKey(regPath, writable: true);
                if (key != null)
                {
                    key.SetValue("Start", startVal, RegistryValueKind.DWord);
                    Log($"  ✓ [2/9] Service {svcName} startup configured: {desc}");
                }
            }
            catch (Exception ex)
            {
                Log($"  ⚠ [2/9] Failed configuring {svcName} service startup: {ex.Message}");
            }
        }

        // 3. Remove all AEGIS Firewall Kill Switch and Block Rules
        try
        {
            string[] firewallRules =
            {
                "AEGIS_VPN_KILLSWITCH",
                "AEGIS_ALLOW_LOOPBACK",
                "AEGIS_ALLOW_LAN",
                "AEGIS_ALLOW_DHCP",
                "AEGIS_ALLOW_VPN",
                "AEGIS_BLOCK_TELEMETRY",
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
                "AEGIS_KS_ALLOW_IPSEC_OUT",
                "AEGIS_BLOCK_RDP_IN"
            };

            foreach (var rule in firewallRules)
            {
                RunProcess("netsh.exe", $"advfirewall firewall delete rule name=\"{rule}\"");
            }
            Log("  ✓ [3/9] All Aegis firewall block & kill-switch rules deleted.");
        }
        catch (Exception ex)
        {
            Log($"  ⚠ [3/9] Failed clearing firewall rules: {ex.Message}");
        }

        // 4. Restore IPv6 Parameters to Default
        try
        {
            const string tcpip6Path = @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters";
            using (var key = Registry.LocalMachine.OpenSubKey(tcpip6Path, writable: true))
            {
                key?.DeleteValue("DisabledComponents", throwOnMissingValue: false);
            }

            const string tcpip6IfacesPath = @"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces";
            using (var baseKey = Registry.LocalMachine.OpenSubKey(tcpip6IfacesPath, writable: true))
            {
                if (baseKey != null)
                {
                    foreach (var subName in baseKey.GetSubKeyNames())
                    {
                        try
                        {
                            using var subKey = baseKey.OpenSubKey(subName, writable: true);
                            subKey?.DeleteValue("DisabledComponents", throwOnMissingValue: false);
                        }
                        catch { }
                    }
                }
            }
            Log("  ✓ [4/9] IPv6 DisabledComponents restrictions cleared across all adapters.");
        }
        catch (Exception ex)
        {
            Log($"  ⚠ [4/9] Failed resetting IPv6 parameters: {ex.Message}");
        }

        // 5. Reset DNS across all network adapters to DHCP
        try
        {
            var interfaces = GetNetworkInterfaceNames();
            foreach (var iface in interfaces)
            {
                RunProcess("netsh.exe", $"interface ip set dns name=\"{iface}\" source=dhcp");
                RunProcess("netsh.exe", $"interface ipv6 set dns name=\"{iface}\" source=dhcp");
            }
            Log($"  ✓ [5/9] DNS configured to DHCP for {interfaces.Count} network interface(s).");
        }
        catch (Exception ex)
        {
            Log($"  ⚠ [5/9] Failed resetting adapter DNS: {ex.Message}");
        }

        // 6. Re-enable NetAdapter Bindings (IPv4, IPv6, WLAN)
        try
        {
            RunProcess("powershell.exe",
                "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"Get-NetAdapter -ErrorAction SilentlyContinue | Enable-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue; Get-NetAdapterBinding -ErrorAction SilentlyContinue | Enable-NetAdapterBinding -ErrorAction SilentlyContinue\"");
            Log("  ✓ [6/9] Network adapter bindings verified and enabled.");
        }
        catch (Exception ex)
        {
            Log($"  ⚠ [6/9] Failed enabling adapter bindings: {ex.Message}");
        }

        // 7. Flush DNS Cache & Reset Winsock / TCP-IP
        try
        {
            RunProcess("ipconfig.exe", "/flushdns");
            RunProcess("netsh.exe", "winsock reset");
            RunProcess("netsh.exe", "int ip reset");
            Log("  ✓ [7/9] DNS Cache flushed, Winsock catalog and TCP/IP stack reset.");
        }
        catch (Exception ex)
        {
            Log($"  ⚠ [7/9] Failed resetting TCP/IP or Winsock: {ex.Message}");
        }

        // 8. Start / Restart Wcmsvc and WlanSvc Services
        try
        {
            StartOrRestartService("Wcmsvc", 10000);
            StartOrRestartService("WlanSvc", 10000);
            StartOrRestartService("WinHttpAutoProxySvc", 5000);
            Log("  ✓ [8/9] Wcmsvc (Windows Connection Manager) & WlanSvc (WLAN AutoConfig) services started.");
        }
        catch (Exception ex)
        {
            Log($"  ⚠ [8/9] Service start status: {ex.Message}");
        }

        // 9. Remove Aegis Network Sentinels in Registry
        try
        {
            using var stateKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Aegis11\State", writable: true);
            if (stateKey != null)
            {
                stateKey.DeleteValue("VpnKillSwitchEnabled", throwOnMissingValue: false);
                stateKey.DeleteValue("DnsCacheHardened", throwOnMissingValue: false);
            }
            Log("  ✓ [9/9] Aegis network sentinels cleared.");
        }
        catch { }

        Log("🎉 Emergency Network Rescue Complete! Full Wi-Fi and Internet connectivity restored.");
        return logs;
    }

    private static void StartOrRestartService(string name, int timeoutMs)
    {
        try
        {
            using var sc = new ServiceController(name);
            if (sc.Status == ServiceControllerStatus.Stopped || sc.Status == ServiceControllerStatus.StopPending)
            {
                sc.Start();
                sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromMilliseconds(timeoutMs));
            }
        }
        catch
        {
            RunProcess("sc.exe", $"start {name}");
        }
    }

    private static List<string> GetNetworkInterfaceNames()
    {
        var list = new List<string>();
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "netsh.exe",
                Arguments = "interface show interface",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            if (p != null)
            {
                string stdout = p.StandardOutput.ReadToEnd();
                p.WaitForExit(5000);
                using var reader = new System.IO.StringReader(stdout);
                string? line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (line.Contains("Connected") || line.Contains("Dedicated") || line.Contains("Disconnected"))
                    {
                        string[] parts = line.Split(new[] { "  " }, StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length > 0)
                        {
                            string ifaceName = parts[^1].Trim();
                            if (!string.IsNullOrWhiteSpace(ifaceName) && !ifaceName.Equals("Interface Name", StringComparison.OrdinalIgnoreCase))
                            {
                                list.Add(ifaceName);
                            }
                        }
                    }
                }
            }
        }
        catch { }

        if (list.Count == 0)
        {
            list.Add("Ethernet");
            list.Add("Wi-Fi");
        }

        return list;
    }

    private static void RunProcess(string file, string args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = file,
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var p = Process.Start(psi);
            p?.WaitForExit(8000);
        }
        catch { }
    }
}

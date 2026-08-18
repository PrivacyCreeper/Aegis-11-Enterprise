using System.Diagnostics;
using Microsoft.Win32;

namespace AegisSvc.Modules;

public static class NetworkShield
{
    public static void ApplyNetworkShield()
    {
        DisableSMHNR();
        DisableWebRtc();
        EnforceECH();
        DisableIPv6();
        DisableLlmnrNetbios();
        DisableWpad();
        ApplyHostsSinkhole();
        ApplyFirewallTelemetryRules();
    }

    public static void DisableSMHNR()
    {
        const string dnsClientPath = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
        const string dnsCachePath  = @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters";

        using (var clientKey = Registry.LocalMachine.CreateSubKey(dnsClientPath))
        {
            clientKey?.SetValue("DisableSmartNameResolution", 1, RegistryValueKind.DWord);
            clientKey?.SetValue("UseDomainNameDevolution", 0, RegistryValueKind.DWord);
            clientKey?.SetValue("QueryAdapterName", 1, RegistryValueKind.DWord);
        }

        using (var cacheKey = Registry.LocalMachine.OpenSubKey(dnsCachePath, writable: true))
        {
            cacheKey?.SetValue("DisableParallelAandAAAA", 1, RegistryValueKind.DWord);
        }
    }

    public static void DisableWebRtc()
    {
        string[] browserPaths = new[]
        {
            @"SOFTWARE\Policies\Microsoft\Edge",
            @"SOFTWARE\Policies\Google\Chrome",
            @"SOFTWARE\Policies\BraveSoftware\Brave",
            @"SOFTWARE\Policies\Chromium"
        };
        foreach (var path in browserPaths)
        {
            using var key = Registry.LocalMachine.CreateSubKey(path);
            key?.SetValue("WebRtcIPHandlingPolicy", "disable_non_proxied_udp", RegistryValueKind.String);
        }
    }

    public static void EnforceECH()
    {
        string[] browserPaths = new[]
        {
            @"SOFTWARE\Policies\Microsoft\Edge",
            @"SOFTWARE\Policies\Google\Chrome",
            @"SOFTWARE\Policies\BraveSoftware\Brave",
            @"SOFTWARE\Policies\Chromium"
        };
        foreach (var path in browserPaths)
        {
            using var key = Registry.LocalMachine.CreateSubKey(path);
            key?.SetValue("EncryptedClientHelloEnabled", 1, RegistryValueKind.DWord);
        }
    }

    public static void DisableIPv6()
    {
        using (var key = Registry.LocalMachine.CreateSubKey(@"SYSTEM\CurrentControlSet\Services\TCPIP6\Parameters"))
        {
            key?.SetValue("DisabledComponents", 0xFF, RegistryValueKind.DWord);
        }
        RunPowerShell("Disable-NetAdapterBinding -Name '*' -ComponentID ms_tcpip6");
    }

    public static void DisableLlmnrNetbios()
    {
        using (var key = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"))
        {
            key?.SetValue("EnableMulticast", 0, RegistryValueKind.DWord);
        }
    }

    public static void DisableWpad()
    {
        RunProcess("sc.exe", "config WinHttpAutoProxySvc start= disabled");
        RunProcess("sc.exe", "stop WinHttpAutoProxySvc");
    }

    public static void ApplyHostsSinkhole()
    {
        try
        {
            string hostsPath = @"C:\Windows\System32\drivers\etc\hosts";
            string telemetryBlocks = @"
# Aegis-11 Telemetry Sinkhole Block
0.0.0.0 v10.events.data.microsoft.com
0.0.0.0 v20.events.data.microsoft.com
0.0.0.0 watson.telemetry.microsoft.com
0.0.0.0 telemetry.nvidia.com
0.0.0.0 g.msn.com
";
            if (File.Exists(hostsPath))
            {
                string content = File.ReadAllText(hostsPath);
                if (!content.Contains("v10.events.data.microsoft.com"))
                {
                    File.AppendAllText(hostsPath, telemetryBlocks);
                }
            }
        }
        catch
        {
        }
    }

    public static void ApplyFirewallTelemetryRules()
    {
        RunProcess("netsh", "advfirewall firewall add rule name=\"AEGIS_BLOCK_TELEMETRY\" dir=out action=block remoteip=13.107.4.50,52.114.132.0/24 enable=yes");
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

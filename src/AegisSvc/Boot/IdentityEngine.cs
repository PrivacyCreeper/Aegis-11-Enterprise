using System.Diagnostics;
using System.Management;
using Microsoft.Win32;
using AegisSvc.Core;

namespace AegisSvc.Boot;

public static class IdentityEngine
{
    public static async Task CycleMachineGuidAsync()
    {
        string newGuid = Guid.NewGuid().ToString();
        await ScheduledTaskElevator.RunAsAsync(() =>
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography", writable: true);
            key?.SetValue("MachineGuid", newGuid, RegistryValueKind.String);

            using var sqmKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\SQMClient", writable: true);
            sqmKey?.SetValue("MachineId", $"{{{newGuid.ToUpper()}}}", RegistryValueKind.String);
        });
    }

    public static async Task WipeAdvertisingIdAsync()
    {
        await ScheduledTaskElevator.RunAsAsync(() =>
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo", writable: true);
            key?.SetValue("Enabled", 0, RegistryValueKind.DWord);
            key?.SetValue("Id", "", RegistryValueKind.String);
        });
    }

    public static async Task EnsureTimezoneUtcAsync(string timezone = "UTC")
    {
        await ScheduledTaskElevator.RunAsAsync(() =>
        {
            RunProcess("tzutil.exe", $"/s \"{timezone}\"");
        });
    }

    public static async Task RandomizeMacAddressesAsync()
    {
        await ScheduledTaskElevator.RunAsAsync(() =>
        {
            try
            {
                using var searcher = new ManagementObjectSearcher("SELECT * FROM Win32_NetworkAdapter WHERE PhysicalAdapter = True");
                foreach (ManagementObject adapter in searcher.Get().Cast<ManagementObject>())
                {
                    string pnpId = adapter["PNPDeviceID"]?.ToString() ?? "";
                    if (string.IsNullOrEmpty(pnpId)) continue;

                    string netCfgId = adapter["GUID"]?.ToString() ?? "";
                    if (string.IsNullOrEmpty(netCfgId)) continue;

                    // Generate locally-administered unicast MAC (first byte: bit 1 set, bit 0 clear e.g. 02, 06, 0A, 0E)
                    byte[] randomBytes = new byte[5];
                    Random.Shared.NextBytes(randomBytes);
                    string mac = $"02{Convert.ToHexString(randomBytes)}";

                    string regPath = $@"SYSTEM\CurrentControlSet\Control\Class\{{4d36e972-e325-11ce-bfc1-08002be10318}}";
                    using var classKey = Registry.LocalMachine.OpenSubKey(regPath, writable: true);
                    if (classKey != null)
                    {
                        foreach (string subKeyName in classKey.GetSubKeyNames())
                        {
                            using var subKey = classKey.OpenSubKey(subKeyName, writable: true);
                            if (subKey?.GetValue("NetCfgInstanceId")?.ToString() == netCfgId)
                            {
                                subKey.SetValue("NetworkAddress", mac, RegistryValueKind.String);
                                break;
                            }
                        }
                    }

                    string deviceId = adapter["DeviceID"]?.ToString() ?? "";
                    RunProcess("netsh", $"interface set interface name=\"{adapter["Name"]}\" admin=disable");
                    Thread.Sleep(500);
                    RunProcess("netsh", $"interface set interface name=\"{adapter["Name"]}\" admin=enable");
                }
            }
            catch
            {
            }
        });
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

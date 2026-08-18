using System.Diagnostics;
using Microsoft.Win32;

namespace AegisSvc.Modules;

public static class HardwareNeutralizer
{
    public static void NeutralizeIntelManagementEngine()
    {
        try
        {
            // Disable HECI driver & IntelMEService
            RunProcess("sc.exe", "config IntelMEService start= disabled");
            RunProcess("sc.exe", "stop IntelMEService");

            using var meiKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\MEI", writable: true);
            meiKey?.SetValue("Start", 4, RegistryValueKind.DWord);
        }
        catch
        {
        }
    }

    public static void NeutralizeNvidiaTelemetry()
    {
        try
        {
            RunProcess("sc.exe", "config NvTelemetryContainer start= disabled");
            RunProcess("sc.exe", "stop NvTelemetryContainer");

            string[] tasks = new[]
            {
                @"\NvTmRep_{B2FE1952-0186-46C3-BAEC-A80AA35AC5B8}",
                @"\NvTmRepOnLogon_{B2FE1952-0186-46C3-BAEC-A80AA35AC5B8}",
                @"\NvTmMon_{B2FE1952-0186-46C3-BAEC-A80AA35AC5B8}"
            };
            foreach (var task in tasks)
            {
                RunProcess("schtasks.exe", $"/change /tn \"{task}\" /disable");
            }
        }
        catch
        {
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

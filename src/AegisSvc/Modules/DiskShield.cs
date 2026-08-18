using System.Diagnostics;
using Microsoft.Win32;

namespace AegisSvc.Modules;

public static class DiskShield
{
    private static readonly string[] AuditModeProtectedLogs = new[]
    {
        "Microsoft-Windows-CodeIntegrity/Operational",
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-AppLocker/EXE and DLL",
        "Microsoft-Windows-AppLocker/MSI and Script",
        "Microsoft-Windows-AppLocker/Packaged app-Deployment"
    };

    public static void DisableHibernation()
    {
        RunProcess("powercfg.exe", "/hibernate off");
    }

    public static void EnablePagefileWipeOnShutdown()
    {
        using var key = Registry.LocalMachine.CreateSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management");
        key?.SetValue("ClearPageFileAtShutdown", 1, RegistryValueKind.DWord);
    }

    public static void ClearSrumDatabase()
    {
        try
        {
            RunProcess("sc.exe", "stop dps");
            string srumPath = @"C:\Windows\System32\SRU\SRUDB.dat";
            if (File.Exists(srumPath))
            {
                File.Delete(srumPath);
            }
            RunProcess("sc.exe", "start dps");
        }
        catch
        {
        }
    }

    public static void ClearEventLogs(bool preserveAuditLogs = true)
    {
        bool wdacInAuditMode = IsWdacInAuditMode();
        bool asrInAuditMode  = IsAsrInAuditMode();
        bool shouldProtect   = preserveAuditLogs && (wdacInAuditMode || asrInAuditMode);

        var allLogs = System.Diagnostics.EventLog.GetEventLogs();

        foreach (var log in allLogs)
        {
            try
            {
                if (shouldProtect && AuditModeProtectedLogs.Any(p => log.LogDisplayName.Contains(p.Split('/')[0], StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }
                System.Diagnostics.Eventing.Reader.EventLogSession.GlobalSession.ClearLog(log.Log);
            }
            catch
            {
            }
        }
    }

    public static void ClearAllEventLogsForce()
    {
        ClearEventLogs(preserveAuditLogs: false);
    }

    private static bool IsWdacInAuditMode()
    {
        string xmlPath = @"C:\Aegis11\WDAC\Aegis11_WDAC_Policy.xml";
        if (!File.Exists(xmlPath)) return false;
        string content = File.ReadAllText(xmlPath);
        return content.Contains("Enabled:Audit Mode");
    }

    private static bool IsAsrInAuditMode()
    {
        string prefs = RunPowerShell("(Get-MpPreference).AttackSurfaceReductionRules_Actions");
        return prefs.Contains("2");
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

    private static string RunPowerShell(string script)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -ExecutionPolicy Bypass -Command \"{script}\"",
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
}

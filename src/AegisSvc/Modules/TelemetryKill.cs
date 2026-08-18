using System.Diagnostics;
using System.ServiceProcess;
using Microsoft.Win32;
using AegisSvc.Core;

namespace AegisSvc.Modules;

public static class TelemetryKill
{
    public static void ApplyTelemetryKill()
    {
        // Layer 1: Group Policy AllowTelemetry=0 (Security level on Enterprise)
        ScheduledTaskElevator.RunAsTrustedInstaller("reg.exe", "add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection\" /v AllowTelemetry /t REG_DWORD /d 0 /f");

        // Layer 2: Disable Services
        string[] services = new[]
        {
            "DiagTrack", "dmwappushservice", "diagnosticshub.standardcollector.service",
            "WerSvc", "WSearch", "MapsBroker", "lfsvc", "RetailDemo", "wisvc"
        };
        foreach (var svc in services)
        {
            DisableService(svc);
        }

        // Layer 3: Disable Scheduled Tasks
        string[] tasks = new[]
        {
            @"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
            @"\Microsoft\Windows\Application Experience\ProgramDataUpdater",
            @"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
            @"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip",
            @"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector",
            @"\Microsoft\Windows\Feedback\Siuf\DmClient"
        };
        foreach (var task in tasks)
        {
            RunProcess("schtasks.exe", $"/change /tn \"{task}\" /disable");
        }

        // Layer 4: ETW Autologgers
        using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\WMI\Autologger\AutoLogger-Diagtrack-Listener", writable: true))
        {
            key?.SetValue("Start", 0, RegistryValueKind.DWord);
        }

        // Layer 5: Cortana, Copilot, Recall
        using (var searchKey = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Windows\Windows Search"))
        {
            searchKey?.SetValue("AllowCortana", 0, RegistryValueKind.DWord);
        }
        using (var aiKey = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Windows\WindowsAI"))
        {
            aiKey?.SetValue("DisableAIDataAnalysis", 1, RegistryValueKind.DWord);
        }
    }

    private static void DisableService(string name)
    {
        try
        {
            using var sc = new ServiceController(name);
            if (sc.Status == ServiceControllerStatus.Running)
            {
                sc.Stop();
            }
        }
        catch
        {
        }
        RunProcess("sc.exe", $"config {name} start= disabled");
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

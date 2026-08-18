using System.IO;
using System.Windows;
using System.Windows.Threading;
using AegisShared.Security;
using AegisUI.Core;

namespace AegisUI;

public partial class App : Application
{
    private static readonly string CrashLogPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "Aegis11",
        "crash_log.txt");

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Global unhandled exception handlers
        AppDomain.CurrentDomain.UnhandledException += CurrentDomain_UnhandledException;
        DispatcherUnhandledException += App_DispatcherUnhandledException;

        // Step 1: Acquire Win32 security token privileges for process
        try
        {
            PrivilegeEscalator.AcquireAllPrivileges();
        }
        catch { }

        // Step 2: Repair Registry ACLs to ensure HKLM\SOFTWARE\Aegis11 is never locked out
        try
        {
            RegistryAclRepair.RepairAegisRegistryAcl();
        }
        catch { }

        // Step 3: Register known-good status
        try
        {
            AegisSelfRegistrar.RegisterAndLockSelf();
        }
        catch { }
    }

    private void App_DispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        LogCrash(e.Exception);
        e.Handled = true;
    }

    private void CurrentDomain_UnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        if (e.ExceptionObject is Exception ex)
        {
            LogCrash(ex);
        }
    }

    private static void LogCrash(Exception ex)
    {
        try
        {
            string? dir = Path.GetDirectoryName(CrashLogPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string entry = $"[{DateTime.UtcNow:O}] UNHANDLED EXCEPTION:\n{ex}\n----------------------------------------\n";
            File.AppendAllText(CrashLogPath, entry);
        }
        catch { }
    }
}

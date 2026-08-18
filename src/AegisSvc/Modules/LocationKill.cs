using Microsoft.Win32;

namespace AegisSvc.Modules;

/// <summary>
/// Applies the kill of Windows Location Services entirely via registry group policy.
/// Distinct from LocationSpoofer — this is the hard disable layer.
/// Called from APPLY_ALL command as a standalone operation.
/// </summary>
public static class LocationKill
{
    public static void ApplyLocationKill()
    {
        // Kill the Windows Location Service at the platform level
        KillWindowsLocationPlatform();

        // Kill lfsvc (Location and GPS Service)
        KillLfSvcService();

        // Deny all app access to location system-wide
        DenyAllAppLocationAccess();
    }

    private static void KillWindowsLocationPlatform()
    {
        try
        {
            const string path = @"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors";
            using var key = Registry.LocalMachine.CreateSubKey(path);
            key?.SetValue("DisableLocation", 1, RegistryValueKind.DWord);
            key?.SetValue("DisableLocationScripting", 1, RegistryValueKind.DWord);
            key?.SetValue("DisableWindowsLocationProvider", 1, RegistryValueKind.DWord);
            key?.SetValue("DisableSensors", 1, RegistryValueKind.DWord);
        }
        catch { }
    }

    private static void KillLfSvcService()
    {
        try
        {
            // lfsvc = Location and GPS framework service
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\lfsvc", writable: true);
            key?.SetValue("Start", 4, RegistryValueKind.DWord); // 4 = Disabled
        }
        catch { }

        try
        {
            using var sc = new System.ServiceProcess.ServiceController("lfsvc");
            if (sc.Status == System.ServiceProcess.ServiceControllerStatus.Running)
            {
                sc.Stop();
            }
        }
        catch { }
    }

    private static void DenyAllAppLocationAccess()
    {
        try
        {
            // Windows consent store — deny location to all apps
            const string consentPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
            using var key = Registry.LocalMachine.CreateSubKey(consentPath);
            key?.SetValue("Value", "Deny", RegistryValueKind.String);

            // Also deny in HKCU for the current user
            using var userKey = Registry.CurrentUser.CreateSubKey(consentPath);
            userKey?.SetValue("Value", "Deny", RegistryValueKind.String);
        }
        catch { }
    }

    public static bool IsLocationKilled()
    {
        var val = Registry.LocalMachine
            .OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors")
            ?.GetValue("DisableLocation");
        return val is int i && i == 1;
    }
}

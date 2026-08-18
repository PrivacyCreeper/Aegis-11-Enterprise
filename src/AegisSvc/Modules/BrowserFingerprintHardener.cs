using Microsoft.Win32;

namespace AegisSvc.Modules;

public static class BrowserFingerprintHardener
{
    public static void ApplyBrowserFingerprintHardening()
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
            key?.SetValue("HardwareAccelerationModeEnabled", 0, RegistryValueKind.DWord);
            key?.SetValue("MediaStreamInsecureFramesAllowed", 0, RegistryValueKind.DWord);
            key?.SetValue("SystemResponsiveness", 100, RegistryValueKind.DWord);
        }
    }
}

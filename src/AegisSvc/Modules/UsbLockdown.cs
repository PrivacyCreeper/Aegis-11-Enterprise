using Microsoft.Win32;

namespace AegisSvc.Modules;

public static class UsbLockdown
{
    public static void DisableUsbMassStorage()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\USBSTOR", writable: true);
        key?.SetValue("Start", 4, RegistryValueKind.DWord); // 4 = Disabled
    }

    public static void EnableUsbMassStorage()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\USBSTOR", writable: true);
        key?.SetValue("Start", 3, RegistryValueKind.DWord); // 3 = Manual
    }

    public static void ApplyAutoRunKill()
    {
        using var key = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer");
        key?.SetValue("NoDriveTypeAutoRun", 0xFF, RegistryValueKind.DWord);
    }
}

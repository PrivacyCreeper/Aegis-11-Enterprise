using Microsoft.Win32;

namespace AegisSvc.Modules;

public static class DoSvcShield
{
    public static void DisableDeliveryOptimizationP2P()
    {
        using var key = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization");
        key?.SetValue("DODownloadMode", 0, RegistryValueKind.DWord); // 0 = HTTP only, no P2P
    }

    public static void DisableDeliveryOptimizationNuclear()
    {
        using var key = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization");
        key?.SetValue("DODownloadMode", 100, RegistryValueKind.DWord); // Fully disabled
    }
}

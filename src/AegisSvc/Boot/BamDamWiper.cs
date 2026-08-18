using Microsoft.Win32;

namespace AegisSvc.Boot;

public static class BamDamWiper
{
    public static async Task WipeOnBootAsync()
    {
        await Task.Run(() =>
        {
            WipeRegistryHive(@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings");
            WipeRegistryHive(@"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings");
        });
    }

    private static void WipeRegistryHive(string basePath)
    {
        try
        {
            using var baseKey = Registry.LocalMachine.OpenSubKey(basePath, writable: true);
            if (baseKey == null) return;

            foreach (string sidSubKey in baseKey.GetSubKeyNames())
            {
                using var sidKey = baseKey.OpenSubKey(sidSubKey, writable: true);
                if (sidKey == null) continue;

                foreach (string valName in sidKey.GetValueNames())
                {
                    if (valName.Equals("SequenceNumber", StringComparison.OrdinalIgnoreCase) ||
                        valName.Equals("Version", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    try
                    {
                        sidKey.DeleteValue(valName);
                    }
                    catch
                    {
                    }
                }
            }
        }
        catch
        {
        }
    }

    public static int GetBamEntryCount()
    {
        int count = 0;
        try
        {
            using var baseKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings");
            if (baseKey != null)
            {
                foreach (string sidSubKey in baseKey.GetSubKeyNames())
                {
                    using var sidKey = baseKey.OpenSubKey(sidSubKey);
                    if (sidKey != null)
                    {
                        count += sidKey.GetValueNames().Count(v => !v.Equals("SequenceNumber", StringComparison.OrdinalIgnoreCase) && !v.Equals("Version", StringComparison.OrdinalIgnoreCase));
                    }
                }
            }
        }
        catch
        {
        }
        return count;
    }
}

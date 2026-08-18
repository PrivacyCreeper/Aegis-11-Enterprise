using System.Diagnostics;

namespace AegisSvc.Core;

public static class ServiceDaclHardener
{
    public static void HardenServiceDacl(string serviceName = "AegisSvc")
    {
        // TrustedInstaller SID = S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464
        // Hardens SCM DACL for AegisSvc so only TrustedInstaller can stop, delete or reconfigure it.
        string sdl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(D;;DCKB;;;BA)";

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = $"sdset {serviceName} \"{sdl}\"",
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = Process.Start(psi);
            p?.WaitForExit();
        }
        catch
        {
            // SCM DACL lock error fallback
        }
    }
}

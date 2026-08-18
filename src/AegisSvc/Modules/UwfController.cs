using System.Diagnostics;

namespace AegisSvc.Modules;

public static class UwfController
{
    public static void EnableUwf(string driveLetter = "C:")
    {
        RunProcess("uwfmgr.exe", $"volume protect {driveLetter}");
        RunProcess("uwfmgr.exe", "overlay set-size 8192");
        RunProcess("uwfmgr.exe", "overlay set-passthrough on");
        RunProcess("uwfmgr.exe", "filter enable");
    }

    public static void DisableUwf()
    {
        RunProcess("uwfmgr.exe", "filter disable");
    }

    public static void EnableServicingMode()
    {
        RunProcess("uwfmgr.exe", "servicing enable");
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

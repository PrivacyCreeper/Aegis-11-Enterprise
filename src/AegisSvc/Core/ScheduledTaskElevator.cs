using System.Diagnostics;

namespace AegisSvc.Core;

public static class ScheduledTaskElevator
{
    public static void RunAsTrustedInstaller(string program, string args)
    {
        string taskName = "Aegis_Elevated_TI_Task";
        string command = $"schtasks /create /tn \"{taskName}\" /tr \"{program} {args}\" /sc once /st 00:00 /ru \"NT SERVICE\\TrustedInstaller\" /rl HIGHEST /f";

        RunCommand("cmd.exe", $"/c {command}");
        RunCommand("schtasks.exe", $"/run /tn \"{taskName}\"");
        Thread.Sleep(1000);
        RunCommand("schtasks.exe", $"/delete /tn \"{taskName}\" /f");
    }

    public static async Task RunAsAsync(Action action)
    {
        await Task.Run(action);
    }

    private static string RunCommand(string fileName, string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var proc = Process.Start(psi);
            if (proc == null) return string.Empty;
            string output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit();
            return output;
        }
        catch
        {
            return string.Empty;
        }
    }
}

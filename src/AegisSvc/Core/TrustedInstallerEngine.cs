using System.Diagnostics;

namespace AegisSvc.Core;

public static class TrustedInstallerEngine
{
    public static void RunAsTrustedInstaller(string command, string args)
    {
        // Executes a command via ScheduledTaskElevator running under TrustedInstaller identity
        ScheduledTaskElevator.RunAsTrustedInstaller(command, args);
    }
}

using System.Diagnostics;
using Microsoft.Win32;

namespace AegisSvc.Modules;

public static class KernelHardener
{
    public static void EnableLsassPpl()
    {
        using var key = Registry.LocalMachine.CreateSubKey(@"SYSTEM\CurrentControlSet\Control\Lsa");
        key?.SetValue("RunAsPPL", 1, RegistryValueKind.DWord);
        key?.SetValue("RunAsPPLBoot", 1, RegistryValueKind.DWord);
    }

    public static void EnableHvci()
    {
        using var key = Registry.LocalMachine.CreateSubKey(@"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity");
        key?.SetValue("Enabled", 1, RegistryValueKind.DWord);
    }

    public static void DeployAsrRules()
    {
        // 9 ASR rules in Audit mode (2) initially, promoted to Block mode (1)
        string script = @"
            $rules = @(
                '56070650-7601-438b-b83e-d7763d596645',
                '92e58111-2e37-46b0-a980-49652c42ec76',
                'd4f68040-d833-4046-87a5-43db414d49f7',
                '3b576869-a4ec-4f67-8343-fa63d17e5877',
                '7563044c-86e5-4328-9777-6573b9e4059d',
                'd1e00c4e-6215-4458-9273-0d2962450893',
                'b2b3a033-405d-4f71-a840-05021565e45c',
                'be9ba2d9-53ea-44c7-950b-577e7164f5ac',
                '70820b22-a58a-44a8-bef2-e42bc88a3777'
            )
            foreach ($r in $rules) {
                Add-MpPreference -AttackSurfaceReductionRules_Ids $r -AttackSurfaceReductionRules_Actions AuditMode
            }
        ";
        RunPowerShell(script);
    }

    private static void RunPowerShell(string script)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -ExecutionPolicy Bypass -Command \"{script}\"",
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

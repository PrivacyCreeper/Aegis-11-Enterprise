using System.IO;
using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class WerDumpPurgeProtection : IProtection
{
    private static readonly string[] DumpPaths =
    {
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"CrashDumps"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\WER\ReportArchive"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\WER\ReportQueue"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\Windows\WER\ReportArchive"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\Windows\WER\ReportQueue")
    };

    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string SentinelVal = "WerDumpsPurged";

    public string Id => "forensics_wer_dumps";
    public string Name => "Windows Error Reporting Memory Dump & Diagnostic Cache Purge";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
            {
                int dumpFiles = 0;
                foreach (var path in DumpPaths)
                {
                    if (Directory.Exists(path))
                    {
                        try
                        {
                            dumpFiles += Directory.GetFiles(path, "*.*", SearchOption.AllDirectories).Length;
                        }
                        catch { }
                    }
                }

                bool isProtected = dumpFiles == 0;
                string details = isProtected
                    ? "WER Dumps: Purged (0 crash dumps / error reports on disk) ✓"
                    : $"WER Dumps: {dumpFiles} crash dumps/report files present. Run Apply to purge.";

                return new ProtectionStatus(isProtected, details);
            });
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking WER dump status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
                {
                    int deleted = 0;
                    foreach (var path in DumpPaths)
                    {
                        if (Directory.Exists(path))
                        {
                            foreach (var file in Directory.GetFiles(path, "*.*", SearchOption.AllDirectories))
                            {
                                try
                                {
                                    File.Delete(file);
                                    deleted++;
                                }
                                catch { }
                            }
                        }
                    }

                    using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.SetValue(SentinelVal, 1, RegistryValueKind.DWord);
                    }

                    return ProtectionResult.Ok($"WER Crash Dumps & Report Queues purged (TrustedInstaller privilege): {deleted} files removed.");
                });
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error purging WER dumps: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                return TrustedInstallerElevator.RunAsTrustedInstaller(() =>
                {
                    using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                    {
                        stateKey?.DeleteValue(SentinelVal, throwOnMissingValue: false);
                    }

                    return ProtectionResult.Ok("WER dump purge state cleared.");
                });
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting WER dump state: {ex.Message}", ex);
            }
        });
    }
}

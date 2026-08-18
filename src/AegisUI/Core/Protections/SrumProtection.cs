using System.IO;
using System.Security;
using System.ServiceProcess;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class SrumProtection : IProtection
{
    private const string AegisStateRegPath = @"SOFTWARE\Aegis11\State";
    private const string SrumClearedSentinel = "SrumCleared";
    private const string DpsServiceName = "DPS";

    public string Id => "forensics_srum";
    public string Name => "Clear SRUM Network & App Usage Database";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            string srumPath = GetSrumDatabasePath();
            bool fileExists = File.Exists(srumPath);
            string fileSizeStr = "Not present";

            if (fileExists)
            {
                try
                {
                    var fi = new FileInfo(srumPath);
                    fileSizeStr = $"{fi.Length / 1024:N0} KB";
                }
                catch
                {
                    fileSizeStr = "Present (locked/unknown size)";
                }
            }

            bool isCleared = false;
            using (var key = Registry.LocalMachine.OpenSubKey(AegisStateRegPath))
            {
                isCleared = key?.GetValue(SrumClearedSentinel) is int val && val == 1;
            }

            string details = $"SRUDB.dat: {fileSizeStr} | State: {(isCleared ? "Cleared (Aegis Protected)" : "Active Logging")}";
            return new ProtectionStatus(isCleared, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking SRUM status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            string srumPath = GetSrumDatabasePath();
            string sruDir = Path.GetDirectoryName(srumPath) ?? string.Empty;
            string backupDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Aegis11", "Backup");
            string backupPath = Path.Combine(backupDir, "SRUDB.dat.bak");

            bool dpsWasRunning = false;

            try
            {
                // Step 1: Backup SRUDB.dat if it exists
                if (File.Exists(srumPath))
                {
                    Directory.CreateDirectory(backupDir);
                    try
                    {
                        File.Copy(srumPath, backupPath, overwrite: true);
                    }
                    catch (IOException)
                    {
                        // If file is locked, we will try copying after stopping DPS
                    }
                }

                // Step 2: Stop DPS (Diagnostic Policy Service)
                try
                {
                    using var sc = new ServiceController(DpsServiceName);
                    if (sc.Status == ServiceControllerStatus.Running || sc.Status == ServiceControllerStatus.StartPending)
                    {
                        dpsWasRunning = true;
                        sc.Stop();
                        try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15)); } catch { }
                    }
                }
                catch { }

                // Best-effort stop DiagTrack if running
                try
                {
                    using var scDiag = new ServiceController("DiagTrack");
                    if (scDiag.Status == ServiceControllerStatus.Running)
                    {
                        scDiag.Stop();
                        try { scDiag.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(5)); } catch { }
                    }
                }
                catch { }

                // If backup copy didn't succeed earlier, try now after DPS stop
                if (File.Exists(srumPath) && !File.Exists(backupPath))
                {
                    try { File.Copy(srumPath, backupPath, overwrite: true); } catch { }
                }

                // Step 3: Delete SRUDB.dat and companion transaction logs
                if (File.Exists(srumPath))
                {
                    try
                    {
                        File.Delete(srumPath);
                    }
                    catch (IOException ioEx)
                    {
                        return ProtectionResult.Fail(
                            "SRUDB.dat is locked by system processes. " +
                            "Reboot and apply again, or verify elevated administrative context.", ioEx);
                    }
                }

                if (Directory.Exists(sruDir))
                {
                    string[] companionPatterns = { "SRUDB.dat.LOG1", "SRUDB.dat.LOG2", "SRU.tmp", "SRU*.log", "SRU*.chk" };
                    foreach (var pattern in companionPatterns)
                    {
                        try
                        {
                            foreach (var f in Directory.GetFiles(sruDir, pattern))
                            {
                                try { File.Delete(f); } catch { }
                            }
                        }
                        catch { }
                    }
                }

                // Step 4: Mark Aegis State Sentinel
                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStateRegPath, writable: true))
                {
                    stateKey?.SetValue(SrumClearedSentinel, 1, RegistryValueKind.DWord);
                }

                return ProtectionResult.Ok(
                    "SRUM network and application resource database cleared. " +
                    "Windows will automatically recreate a fresh SRUDB.dat on application activity. " +
                    @"Backup preserved under ProgramData\Aegis11\Backup\.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied deleting SRUM database. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented clearing SRUM database.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error clearing SRUM database: {ex.Message}", ex);
            }
            finally
            {
                // Always attempt to restart DPS service if it was originally running
                if (dpsWasRunning)
                {
                    try
                    {
                        using var sc = new ServiceController(DpsServiceName);
                        if (sc.Status == ServiceControllerStatus.Stopped)
                        {
                            sc.Start();
                            try { sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(15)); } catch { }
                        }
                    }
                    catch { }
                }
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            string srumPath = GetSrumDatabasePath();
            string backupPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Aegis11", "Backup", "SRUDB.dat.bak");

            bool dpsWasRunning = false;

            try
            {
                if (File.Exists(backupPath))
                {
                    // Stop DPS before restoring file
                    try
                    {
                        using var sc = new ServiceController(DpsServiceName);
                        if (sc.Status == ServiceControllerStatus.Running || sc.Status == ServiceControllerStatus.StartPending)
                        {
                            dpsWasRunning = true;
                            sc.Stop();
                            try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15)); } catch { }
                        }
                    }
                    catch { }

                    File.Copy(backupPath, srumPath, overwrite: true);
                }

                // Delete state sentinel
                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStateRegPath, writable: true))
                {
                    stateKey?.DeleteValue(SrumClearedSentinel, throwOnMissingValue: false);
                }

                return ProtectionResult.Ok(
                    "SRUM database restored to original state (or automatically initialized fresh by Windows DPS).");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied restoring SRUM database. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented restoring SRUM database.", ex);
            }
            catch (IOException ex)
            {
                return ProtectionResult.Fail($"File error restoring SRUM database: {ex.Message}", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting SRUM database: {ex.Message}", ex);
            }
            finally
            {
                if (dpsWasRunning)
                {
                    try
                    {
                        using var sc = new ServiceController(DpsServiceName);
                        if (sc.Status == ServiceControllerStatus.Stopped)
                        {
                            sc.Start();
                            try { sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(15)); } catch { }
                        }
                    }
                    catch { }
                }
            }
        });
    }

    private static string GetSrumDatabasePath()
    {
        return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32", "sru", "SRUDB.dat");
    }
}

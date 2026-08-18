using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Security;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class SuspiciousProcessMonitor : IProtection
{
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string ScanSentinelVal = "ProcessScanCompleted";

    private record ProcessScanResult(
        int Pid,
        string Name,
        string Path,
        bool IsSigned,
        bool HasOutboundTcp,
        string SuspicionReason);

    public string Id => "antirat_process_monitor";
    public string Name => "Unsigned Process + Active Network Connection Scanner";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            bool scanDone = false;
            using (var key = Registry.LocalMachine.OpenSubKey(AegisStatePath))
            {
                scanDone = key?.GetValue(ScanSentinelVal) is int v && v == 1;
            }

            if (!scanDone)
            {
                return new ProtectionStatus(false,
                    "Process scanner: No scan performed yet. Run Apply to scan.");
            }

            var suspicious = RunScan();
            bool isProtected = (suspicious.Count == 0);

            string details = (suspicious.Count == 0)
                ? "Process scan: No unsigned processes with TCP connections found ✓"
                : $"⚠️ {suspicious.Count} suspicious process(es): " +
                  string.Join(", ", suspicious.Select(p => $"{p.Name}(PID:{p.Pid})"));

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking process status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                var results = RunScan();

                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.SetValue(ScanSentinelVal, 1, RegistryValueKind.DWord);
                }

                if (results.Count == 0)
                {
                    return ProtectionResult.Ok(
                        $"Process scan complete. {Process.GetProcesses().Length} processes scanned. " +
                        "No unsigned processes with active TCP connections found.");
                }

                string report = string.Join("\n",
                    results.Select(r => $"  PID {r.Pid}: {r.Name} | {r.Path} | {r.SuspicionReason}"));

                return ProtectionResult.Ok(
                    $"⚠️ Scan complete. {results.Count} suspicious process(es) detected:\n{report}\n" +
                    "RECOMMENDED: Investigate these processes via Task Manager → Details. Do NOT terminate without identification.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied executing process scan. Administrator privileges required.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error executing process scan: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.DeleteValue(ScanSentinelVal, throwOnMissingValue: false);
                }

                return ProtectionResult.Ok("Process scan state cleared. Run Apply to re-scan.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied clearing scan state. Administrator privileges required.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting process scan: {ex.Message}", ex);
            }
        });
    }

    private static bool IsProcessSigned(string executablePath)
    {
        try
        {
            var cert = new X509Certificate2(executablePath);
            return cert != null;
        }
        catch
        {
            return false;
        }
    }

    private static HashSet<int> GetPidsWithTcpConnections()
    {
        var pids = new HashSet<int>();
        try
        {
            var (exitCode, stdout, _) = ProcessRunner.Run("netstat.exe", "-ano -p TCP", 15000);
            if (exitCode == 0 && !string.IsNullOrWhiteSpace(stdout))
            {
                using var reader = new StringReader(stdout);
                string? line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (line.Contains("ESTABLISHED", StringComparison.OrdinalIgnoreCase) ||
                        line.Contains("CLOSE_WAIT", StringComparison.OrdinalIgnoreCase))
                    {
                        string[] tokens = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                        if (tokens.Length >= 5)
                        {
                            string pidStr = tokens[^1];
                            if (int.TryParse(pidStr, out int pid))
                            {
                                pids.Add(pid);
                            }
                        }
                    }
                }
            }
        }
        catch { }

        return pids;
    }

    private List<ProcessScanResult> RunScan()
    {
        var results = new ConcurrentBag<ProcessScanResult>();
        var tcpPids = GetPidsWithTcpConnections();
        var processes = Process.GetProcesses();

        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount, 2, 8)
        };

        Parallel.ForEach(processes, parallelOptions, proc =>
        {
            try
            {
                string path = string.Empty;
                try
                {
                    path = proc.MainModule?.FileName ?? string.Empty;
                }
                catch
                {
                    return; // Protected system processes
                }

                if (string.IsNullOrEmpty(path) || !File.Exists(path))
                {
                    return;
                }

                bool hasTcp = tcpPids.Contains(proc.Id);
                if (!hasTcp)
                {
                    return; // Skip expensive signature check for processes with no active TCP connection
                }

                bool signed = IsProcessSigned(path);
                if (!signed)
                {
                    results.Add(new ProcessScanResult(
                        proc.Id,
                        proc.ProcessName,
                        path,
                        signed,
                        hasTcp,
                        "Unsigned executable with active outbound TCP connection"));
                }
            }
            catch
            {
                // Continue scanning
            }
            finally
            {
                try { proc.Dispose(); } catch { }
            }
        });

        return results.OrderBy(r => r.Pid).ToList();
    }
}

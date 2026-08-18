using System.Security;
using Microsoft.Win32;

namespace AegisUI.Core.Protections;

public class StartupIntegrityMonitor : IProtection
{
    private const string SnapshotRegPath = @"SOFTWARE\Aegis11\StartupSnapshot";
    private const string AegisStatePath = @"SOFTWARE\Aegis11\State";
    private const string SnapshotSentinelVal = "StartupSnapshotTaken";

    private static readonly string[] StartupKeys =
    {
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        @"Software\Microsoft\Windows\CurrentVersion\Run",
        @"Software\Microsoft\Windows\CurrentVersion\RunOnce"
    };

    private record StartupEntry(string Source, string Name, string Value);

    public string Id => "antirat_startup_integrity";
    public string Name => "Startup Entry Integrity Monitor (RAT Persistence Detector)";

    public ProtectionStatus CheckStatus()
    {
        try
        {
            bool snapshotTaken = false;
            using (var key = Registry.LocalMachine.OpenSubKey(AegisStatePath))
            {
                snapshotTaken = key?.GetValue(SnapshotSentinelVal) is int v && v == 1;
            }

            if (!snapshotTaken)
            {
                return new ProtectionStatus(false,
                    "Startup monitor: No baseline snapshot taken. Run Apply to scan.");
            }

            var current = ScanCurrentStartupEntries();
            current.AddRange(ScanScheduledTasks());
            var snapshot = LoadSnapshot();
            var newEntries = FindNewEntries(current, snapshot);

            bool isProtected = (newEntries.Count == 0);
            string details;
            if (newEntries.Count == 0)
            {
                details = $"Startup monitor: {snapshot.Count} entries baselined | No new entries detected ✓";
            }
            else
            {
                details = $"⚠️ {newEntries.Count} NEW startup entries detected: " +
                          string.Join(", ", newEntries.Select(e => $"{e.Source}\\{e.Name}"));
            }

            return new ProtectionStatus(isProtected, details);
        }
        catch (SecurityException ex)
        {
            return new ProtectionStatus(false, $"Permission check failed: {ex.Message}");
        }
        catch (Exception ex)
        {
            return new ProtectionStatus(false, $"Error checking startup integrity status: {ex.Message}");
        }
    }

    public async Task<ProtectionResult> Apply()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Scan all current startup entries and non-Microsoft scheduled tasks
                var all = ScanCurrentStartupEntries();
                all.AddRange(ScanScheduledTasks());

                // Step 2: Save baseline snapshot to registry
                SaveSnapshot(all);

                // Step 3: Mark Aegis State Sentinel
                using (var stateKey = Registry.LocalMachine.CreateSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.SetValue(SnapshotSentinelVal, 1, RegistryValueKind.DWord);
                }

                int hklmCount = all.Count(e => e.Source.Contains("HKLM"));
                int hkcuCount = all.Count(e => e.Source.Contains("HKCU"));
                int taskCount = all.Count(e => e.Source == "ScheduledTask");

                return ProtectionResult.Ok(
                    $"Startup baseline captured: {all.Count} entries recorded " +
                    $"({hklmCount} HKLM, {hkcuCount} HKCU, {taskCount} tasks). " +
                    "Run CheckStatus at any time to detect new persistence entries.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied saving startup baseline snapshot. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented saving baseline snapshot.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error capturing startup baseline: {ex.Message}", ex);
            }
        });
    }

    public async Task<ProtectionResult> Revert()
    {
        return await Task.Run(() =>
        {
            try
            {
                // Step 1: Delete entire snapshot registry tree
                try
                {
                    Registry.LocalMachine.DeleteSubKeyTree(SnapshotRegPath, throwOnMissingSubKey: false);
                }
                catch { }

                // Step 2: Remove sentinel
                using (var stateKey = Registry.LocalMachine.OpenSubKey(AegisStatePath, writable: true))
                {
                    stateKey?.DeleteValue(SnapshotSentinelVal, throwOnMissingValue: false);
                }

                return ProtectionResult.Ok(
                    "Startup integrity monitor cleared. Baseline snapshot deleted. Run Apply to re-baseline.");
            }
            catch (UnauthorizedAccessException ex)
            {
                return ProtectionResult.Fail("Access denied clearing startup baseline. Administrator privileges required.", ex);
            }
            catch (SecurityException ex)
            {
                return ProtectionResult.Fail("Security policy prevented clearing baseline snapshot.", ex);
            }
            catch (Exception ex)
            {
                return ProtectionResult.Fail($"Unexpected error reverting startup baseline: {ex.Message}", ex);
            }
        });
    }

    private List<StartupEntry> ScanCurrentStartupEntries()
    {
        var entries = new List<StartupEntry>();
        try
        {
            // First two paths: HKLM
            for (int i = 0; i < 2; i++)
            {
                string path = StartupKeys[i];
                using var key = Registry.LocalMachine.OpenSubKey(path);
                if (key != null)
                {
                    foreach (var valueName in key.GetValueNames())
                    {
                        string val = key.GetValue(valueName)?.ToString() ?? string.Empty;
                        entries.Add(new StartupEntry("HKLM Run/RunOnce", valueName, val));
                    }
                }
            }

            // Last two paths: HKCU
            for (int i = 2; i < 4; i++)
            {
                string path = StartupKeys[i];
                using var key = Registry.CurrentUser.OpenSubKey(path);
                if (key != null)
                {
                    foreach (var valueName in key.GetValueNames())
                    {
                        string val = key.GetValue(valueName)?.ToString() ?? string.Empty;
                        entries.Add(new StartupEntry("HKCU Run/RunOnce", valueName, val));
                    }
                }
            }
        }
        catch { }

        return entries;
    }

    private List<StartupEntry> ScanScheduledTasks()
    {
        var entries = new List<StartupEntry>();
        try
        {
            var (exitCode, stdout, _) = ProcessRunner.Run("schtasks.exe", "/Query /FO CSV /NH", 20000);
            if (exitCode == 0 && !string.IsNullOrWhiteSpace(stdout))
            {
                using var reader = new System.IO.StringReader(stdout);
                string? line;
                while ((line = reader.ReadLine()) != null)
                {
                    string taskName = ExtractTaskNameFromCsvLine(line);
                    if (!string.IsNullOrWhiteSpace(taskName))
                    {
                        if (taskName.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase) ||
                            taskName.StartsWith(@"Microsoft\", StringComparison.OrdinalIgnoreCase))
                        {
                            continue; // Skip Windows built-in tasks to prevent false positives
                        }

                        entries.Add(new StartupEntry("ScheduledTask", taskName, string.Empty));
                    }
                }
            }
        }
        catch { }

        return entries;
    }

    private void SaveSnapshot(List<StartupEntry> entries)
    {
        try
        {
            // Wipe existing snapshot subkeys
            Registry.LocalMachine.DeleteSubKeyTree(SnapshotRegPath, throwOnMissingSubKey: false);
        }
        catch { }

        using var baseKey = Registry.LocalMachine.CreateSubKey(SnapshotRegPath, writable: true);
        if (baseKey == null) return;

        baseKey.SetValue("EntryCount", entries.Count, RegistryValueKind.DWord);

        for (int i = 0; i < entries.Count; i++)
        {
            var entry = entries[i];
            using var subKey = baseKey.CreateSubKey(i.ToString(), writable: true);
            if (subKey != null)
            {
                subKey.SetValue("Source", entry.Source, RegistryValueKind.String);
                subKey.SetValue("Name", entry.Name, RegistryValueKind.String);
                subKey.SetValue("Value", entry.Value, RegistryValueKind.String);
            }
        }
    }

    private List<StartupEntry> LoadSnapshot()
    {
        var list = new List<StartupEntry>();
        try
        {
            using var baseKey = Registry.LocalMachine.OpenSubKey(SnapshotRegPath);
            if (baseKey == null) return list;

            int count = baseKey.GetValue("EntryCount") is int c ? c : 0;
            for (int i = 0; i < count; i++)
            {
                using var subKey = baseKey.OpenSubKey(i.ToString());
                if (subKey != null)
                {
                    string source = subKey.GetValue("Source")?.ToString() ?? string.Empty;
                    string name = subKey.GetValue("Name")?.ToString() ?? string.Empty;
                    string val = subKey.GetValue("Value")?.ToString() ?? string.Empty;
                    list.Add(new StartupEntry(source, name, val));
                }
            }
        }
        catch { }

        return list;
    }

    private static List<StartupEntry> FindNewEntries(
        List<StartupEntry> current, List<StartupEntry> snapshot)
    {
        return current.Where(c => !snapshot.Any(s =>
            string.Equals(s.Source, c.Source, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(s.Name, c.Name, StringComparison.OrdinalIgnoreCase)))
        .ToList();
    }

    private static string ExtractTaskNameFromCsvLine(string csvLine)
    {
        if (string.IsNullOrWhiteSpace(csvLine)) return string.Empty;

        if (csvLine.StartsWith("\""))
        {
            int nextQuote = csvLine.IndexOf('"', 1);
            if (nextQuote > 1)
            {
                return csvLine.Substring(1, nextQuote - 1);
            }
        }

        int firstComma = csvLine.IndexOf(',');
        return firstComma > 0 ? csvLine.Substring(0, firstComma) : csvLine;
    }
}

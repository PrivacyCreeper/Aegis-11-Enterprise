using System.IO;
using System.Text;

namespace AegisUI.Core;

public class AegisDiagnosticAudit
{
    public record AuditEntry(
        string ProtectionId,
        string ProtectionName,
        ProtectionCategory Category,
        bool IsActive,
        string Details,
        string Status); // "PASS" "FAIL" "WARN" "N/A"

    public async Task<List<AuditEntry>> RunFullAuditAsync(IProgress<string>? progress = null)
    {
        var results = new List<AuditEntry>();
        var all = ProtectionRegistry.GetAllCategorized();
        int done = 0;

        foreach (var cp in all)
        {
            progress?.Report($"Auditing ({++done}/{all.Count}): {cp.Protection.Name}");
            try
            {
                var status = await Task.Run(() => cp.Protection.CheckStatus());
                string auditStatus = status.IsActive ? "PASS" : "FAIL";

                // Special N/A cases
                if (status.Details.Contains("Not installed", StringComparison.OrdinalIgnoreCase) ||
                    status.Details.Contains("No scan performed", StringComparison.OrdinalIgnoreCase))
                {
                    auditStatus = "N/A";
                }

                results.Add(new AuditEntry(
                    cp.Protection.Id,
                    cp.Protection.Name,
                    cp.Category,
                    status.IsActive,
                    status.Details,
                    auditStatus));
            }
            catch (Exception ex)
            {
                results.Add(new AuditEntry(
                    cp.Protection.Id,
                    cp.Protection.Name,
                    cp.Category,
                    false,
                    $"Audit error: {ex.Message}",
                    "WARN"));
            }
        }
        return results;
    }

    public string GenerateReport(List<AuditEntry> entries)
    {
        int pass = entries.Count(e => e.Status == "PASS");
        int fail = entries.Count(e => e.Status == "FAIL");
        int warn = entries.Count(e => e.Status == "WARN");
        int na   = entries.Count(e => e.Status == "N/A");

        var sb = new StringBuilder();
        sb.AppendLine("═══════════════════════════════════════════════");
        sb.AppendLine("  AEGIS-11 ENTERPRISE — SECURITY AUDIT REPORT");
        sb.AppendLine($"  Generated: {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine("═══════════════════════════════════════════════");
        sb.AppendLine($"  SCORE: {pass}/{entries.Count} | PASS:{pass} FAIL:{fail} WARN:{warn} N/A:{na}");
        sb.AppendLine("═══════════════════════════════════════════════");

        foreach (var category in Enum.GetValues<ProtectionCategory>())
        {
            var catEntries = entries.Where(e => e.Category == category).ToList();
            if (!catEntries.Any()) continue;
            sb.AppendLine($"\n  [{category.ToString().ToUpper()}]");
            foreach (var e in catEntries)
            {
                string icon = e.Status switch
                {
                    "PASS" => "✓",
                    "FAIL" => "✗",
                    "WARN" => "⚠",
                    _ => "–"
                };
                sb.AppendLine($"  {icon} {e.ProtectionName}");
                sb.AppendLine($"    {e.Details}");
            }
        }
        sb.AppendLine("\n═══════════════════════════════════════════════");
        return sb.ToString();
    }

    public void ExportToFile(string report)
    {
        string path = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
            $"Aegis11_Audit_{DateTime.Now:yyyyMMdd_HHmmss}.txt");
        File.WriteAllText(path, report, Encoding.UTF8);
    }
}

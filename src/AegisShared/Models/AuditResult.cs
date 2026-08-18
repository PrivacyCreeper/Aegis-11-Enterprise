namespace AegisShared.Models;

public class AuditResult
{
    public int CheckId { get; set; }
    public string Name { get; set; } = "";
    public string Category { get; set; } = "";
    public bool Passed { get; set; }
    public string Details { get; set; } = "";

    public string PassedText => Passed ? "✅ PASS" : "❌ FAIL";
    public string StatusBrush => Passed ? "#00FF66" : "#FF4444";
}

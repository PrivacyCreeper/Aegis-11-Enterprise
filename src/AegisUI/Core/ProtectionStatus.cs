namespace AegisUI.Core;

public class ProtectionStatus
{
    public bool IsActive { get; set; }
    public string Details { get; set; } = string.Empty;
    public DateTime LastChecked { get; set; } = DateTime.Now;

    public ProtectionStatus() { }

    public ProtectionStatus(bool isActive, string details)
    {
        IsActive = isActive;
        Details = details;
        LastChecked = DateTime.Now;
    }
}

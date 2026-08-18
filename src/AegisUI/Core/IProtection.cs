namespace AegisUI.Core;

public interface IProtection
{
    string Id { get; }
    string Name { get; }
    ProtectionStatus CheckStatus();
    Task<ProtectionResult> Apply();
    Task<ProtectionResult> Revert();

    bool RequiresReboot => false;
    bool IsReversible => true;
    string RiskLevel => "LOW"; // "LOW", "MEDIUM", "HIGH"
}

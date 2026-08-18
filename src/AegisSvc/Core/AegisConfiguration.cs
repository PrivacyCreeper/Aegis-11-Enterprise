using System.Text.Json;

namespace AegisSvc.Core;

public class AegisConfiguration
{
    private static readonly string ConfigPath = @"C:\ProgramData\Aegis11\config.json";

    public bool VpnKillSwitchEnabled { get; set; } = true;
    public bool AllowLanWithoutVpn { get; set; } = true;
    public bool TrafficChaffingEnabled { get; set; } = true;
    public string SelectedVpnProviderId { get; set; } = "AUTO";
    public string SelectedLocationPresetId { get; set; } = "REYKJAVIK";
    public bool PreserveAuditLogsInAuditMode { get; set; } = true;

    public static AegisConfiguration Load()
    {
        try
        {
            if (File.Exists(ConfigPath))
            {
                string json = File.ReadAllText(ConfigPath);
                return JsonSerializer.Deserialize<AegisConfiguration>(json) ?? new AegisConfiguration();
            }
        }
        catch
        {
        }
        return new AegisConfiguration();
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath)!);
            string json = JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(ConfigPath, json);
        }
        catch
        {
        }
    }
}

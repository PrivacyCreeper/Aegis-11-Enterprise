namespace AegisShared.Models;

public class IpcCommand
{
    public string Command { get; set; } = "";
    public string Module { get; set; } = "";
    public string Payload { get; set; } = "";
    public string HMAC { get; set; } = "";
    public long Timestamp { get; set; }
}

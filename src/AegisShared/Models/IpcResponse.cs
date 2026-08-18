namespace AegisShared.Models;

public class IpcResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = "";
    public string DataJson { get; set; } = "";
    public int ErrorCode { get; set; }
}

namespace AegisShared.Models;

public class LocationPreset
{
    public string Id { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public double Latitude { get; set; }
    public double Longitude { get; set; }
    public double Altitude { get; set; }
    public string Timezone { get; set; } = "UTC";
}

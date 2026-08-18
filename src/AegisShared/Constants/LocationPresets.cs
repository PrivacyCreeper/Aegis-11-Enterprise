using AegisShared.Models;

namespace AegisShared.Constants;

public static class LocationPresets
{
    public static readonly LocationPreset[] Cities = new[]
    {
        new LocationPreset
        {
            Id          = "REYKJAVIK",
            DisplayName = "Reykjavík, Iceland 🇮🇸",
            Latitude    = 64.1355,
            Longitude   = -21.8954,
            Altitude    = 18.0,
            Timezone    = "UTC"
        },
        new LocationPreset
        {
            Id          = "ZURICH",
            DisplayName = "Zürich, Switzerland 🇨🇭",
            Latitude    = 47.3769,
            Longitude   = 8.5417,
            Altitude    = 408.0,
            Timezone    = "Central European Standard Time"
        },
        new LocationPreset
        {
            Id          = "OSLO",
            DisplayName = "Oslo, Norway 🇳🇴",
            Latitude    = 59.9139,
            Longitude   = 10.7522,
            Altitude    = 23.0,
            Timezone    = "Central European Standard Time"
        },
        new LocationPreset
        {
            Id          = "AMSTERDAM",
            DisplayName = "Amsterdam, Netherlands 🇳🇱",
            Latitude    = 52.3676,
            Longitude   = 4.9041,
            Altitude    = -2.0,
            Timezone    = "Central European Standard Time"
        },
        new LocationPreset
        {
            Id          = "TORONTO",
            DisplayName = "Toronto, Canada 🇨🇦",
            Latitude    = 43.6532,
            Longitude   = -79.3832,
            Altitude    = 76.0,
            Timezone    = "Eastern Standard Time"
        },
        new LocationPreset
        {
            Id          = "SINGAPORE",
            DisplayName = "Singapore 🇸🇬",
            Latitude    = 1.3521,
            Longitude   = 103.8198,
            Altitude    = 15.0,
            Timezone    = "Singapore Standard Time"
        },
        new LocationPreset
        {
            Id          = "TOKYO",
            DisplayName = "Tokyo, Japan 🇯🇵",
            Latitude    = 35.6762,
            Longitude   = 139.6503,
            Altitude    = 40.0,
            Timezone    = "Tokyo Standard Time"
        },
        new LocationPreset
        {
            Id          = "CUSTOM",
            DisplayName = "Custom Coordinates",
            Latitude    = 0.0,
            Longitude   = 0.0,
            Altitude    = 0.0,
            Timezone    = "UTC"
        }
    };
}

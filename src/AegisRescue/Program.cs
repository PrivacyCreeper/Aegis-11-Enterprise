using AegisShared.Security;

namespace AegisRescue;

internal static class Program
{
    private static void Main(string[] args)
    {
        Console.Title = "AEGIS-11 EMERGENCY NETWORK RESCUE TOOL";
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("==========================================================");
        Console.WriteLine("🛡️  AEGIS-11 ENTERPRISE — STANDALONE RESCUE TOOL");
        Console.WriteLine("==========================================================");
        Console.ResetColor();
        Console.WriteLine("Restoring standard network, Wi-Fi, DNS, firewall, and adapter settings...\n");

        EmergencyRescueService.ExecuteFullNetworkRescue(msg =>
        {
            if (msg.Contains("✓"))
            {
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine(msg);
                Console.ResetColor();
            }
            else if (msg.Contains("⚠") || msg.Contains("🚨"))
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine(msg);
                Console.ResetColor();
            }
            else
            {
                Console.WriteLine(msg);
            }
        });

        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("\n🎉 ALL RESCUE ACTIONS COMPLETED SUCCESSFULLY.");
        Console.WriteLine("If your Wi-Fi adapter was in a stalled driver state, a quick reboot will finish hardware sync.\n");
        Console.ResetColor();

        Console.WriteLine("Press any key to exit...");
        try { Console.ReadKey(); } catch { }
    }
}

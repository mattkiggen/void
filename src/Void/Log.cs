using System.Globalization;

namespace VoidDns;

/// <summary>Writes timestamped log lines to stderr.</summary>
internal static class Log
{
    public static void Write(string message) =>
        Console.Error.WriteLine($"{DateTime.Now.ToString("yyyy/MM/dd HH:mm:ss", CultureInfo.InvariantCulture)} {message}");
}

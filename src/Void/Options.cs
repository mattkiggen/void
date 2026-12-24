namespace VoidDns;

/// <summary>Command-line options. Flags win over VOID_* environment variables, which win over defaults.</summary>
internal sealed record Options(string DnsAddress, string HttpAddress, string DataDirectory)
{
    public const string Usage = """
        Usage of void:
          -dns-addr string
                DNS listen address (UDP and TCP) (default ":5300", env VOID_DNS_ADDR)
          -http-addr string
                Web UI and API listen address (default ":8080", env VOID_HTTP_ADDR)
          -data-dir string
                Directory for SQLite database (void.db) (default "./data", env VOID_DATA_DIR)
        """;

    /// <summary>
    /// Parses flags written as "-flag value" or "-flag=value", with one or two dashes. Returns null if help
    /// was requested, and throws <see cref="FormatException"/> for anything unknown.
    /// </summary>
    public static Options? Parse(ReadOnlySpan<string> args, Func<string, string?> environment)
    {
        var options = new Options(
            FromEnvironment("VOID_DNS_ADDR", ":5300"),
            FromEnvironment("VOID_HTTP_ADDR", ":8080"),
            FromEnvironment("VOID_DATA_DIR", "./data"));

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (!arg.StartsWith('-'))
            {
                throw new FormatException($"unexpected argument: {arg}");
            }
            var name = arg[(arg.StartsWith("--", StringComparison.Ordinal) ? 2 : 1)..];
            if (name is "h" or "help")
            {
                return null;
            }

            string? value = null;
            var equals = name.IndexOf('=');
            if (equals >= 0)
            {
                (name, value) = (name[..equals], name[(equals + 1)..]);
            }
            if (name is not ("dns-addr" or "http-addr" or "data-dir"))
            {
                throw new FormatException($"flag provided but not defined: -{name}");
            }
            if (value is null)
            {
                value = ++i < args.Length
                    ? args[i]
                    : throw new FormatException($"flag needs an argument: -{name}");
            }

            options = name switch
            {
                "dns-addr" => options with { DnsAddress = value },
                "http-addr" => options with { HttpAddress = value },
                _ => options with { DataDirectory = value },
            };
        }
        return options;

        string FromEnvironment(string key, string fallback) =>
            environment(key)?.Trim() is { Length: > 0 } value ? value : fallback;
    }
}

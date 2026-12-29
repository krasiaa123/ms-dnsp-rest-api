namespace DnsGateway.Api;

public enum Permission { None = 0, Read = 1, Write = 2, ZoneAdmin = 3 }

public sealed class GatewayOptions
{
    /// <summary>Accept Windows (Negotiate) sign-in. Works in IIS and in the Windows Service.</summary>
    public bool WindowsAuthentication { get; set; }
    /// <summary>Allow plain HTTP from other machines, for example behind a proxy that ends TLS.</summary>
    public bool AllowInsecureHttp { get; set; }
    /// <summary>Serve Swagger UI at /swagger. The page needs no sign-in, but every call made from it does.</summary>
    public bool Swagger { get; set; } = true;
    public string AuditFile { get; set; } = "logs/audit.jsonl";
    public int CallTimeoutSeconds { get; set; } = 30;
    public int MaxConnectionsPerServer { get; set; } = 4;
    public string[] ProtectedZones { get; set; } = [];
    public Dictionary<string, ServerEntry> Servers { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public ApiKeyEntry[] ApiKeys { get; set; } = [];
    public AccessRule[] Access { get; set; } = [];

    public sealed class ServerEntry
    {
        public string Host { get; set; } = "";
        public int? Port { get; set; }
        public string ServiceClass { get; set; } = "host";
    }

    public sealed class ApiKeyEntry
    {
        public string Name { get; set; } = "";
        public string Sha256 { get; set; } = "";
    }

    public sealed class AccessRule
    {
        public string[] Principals { get; set; } = [];
        public string[] Servers { get; set; } = [];
        public string[] Zones { get; set; } = [];
        public Permission Permission { get; set; }
    }

    public void Validate()
    {
        var errors = new List<string>();
        foreach (var (name, s) in Servers)
            if (string.IsNullOrWhiteSpace(s.Host) || System.Net.IPAddress.TryParse(s.Host, out _))
                errors.Add($"Servers:{name}:Host must be a full host name, because Kerberos does not work with IP addresses.");
        foreach (var k in ApiKeys)
            if (string.IsNullOrWhiteSpace(k.Name) || k.Sha256.Length != 64 || !k.Sha256.All(char.IsAsciiHexDigit))
                errors.Add($"ApiKeys '{k.Name}' needs a name and a SHA-256 hash in hex. Run the program with 'new-key' to make one.");
        if (ApiKeys.Select(k => k.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() != ApiKeys.Length) errors.Add("ApiKeys names must be unique.");
        if (CallTimeoutSeconds < 1 || MaxConnectionsPerServer < 1) errors.Add("CallTimeoutSeconds and MaxConnectionsPerServer must be at least 1.");
        if (errors.Count > 0) throw new InvalidOperationException("Invalid Gateway configuration:\n - " + string.Join("\n - ", errors));
    }
}

using System.Text.Encodings.Web;
using System.Text.Json;

namespace DnsGateway.Api;

/// <summary>Appends one JSON line per change. The DNS server only ever sees the gateway's account, so this is the record of who did what.</summary>
public sealed class AuditLog : IDisposable
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
        Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
    };
    private readonly StreamWriter _file;
    private readonly ILogger<AuditLog> _log;

    public AuditLog(GatewayOptions options, IHostEnvironment env, ILogger<AuditLog> log)
    {
        _log = log;
        var path = Path.GetFullPath(options.AuditFile, env.ContentRootPath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        _file = new StreamWriter(new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite)) { AutoFlush = true };
    }

    /// <summary>Written before the change is sent. If this throws, the change is not made.</summary>
    public string Begin(HttpContext http, string action, string server, string zone, object? before, object? after)
    {
        var id = Guid.NewGuid().ToString("N");
        Write(new
        {
            time = DateTime.UtcNow, id, stage = "begin", caller = http.User.Identity?.Name, remoteIp = http.Connection.RemoteIpAddress?.ToString(),
            action, server, zone, before, after
        });
        return id;
    }

    /// <summary>Records the outcome: ok, failed (nothing changed) or unknown (the connection broke mid-call).</summary>
    public void End(string id, string outcome, string? detail = null)
    {
        try { Write(new { time = DateTime.UtcNow, id, stage = "end", outcome, detail }); }
        catch (Exception e) { _log.LogError(e, "Could not write the audit outcome {Outcome} for {Id}", outcome, id); }
    }

    private void Write(object entry)
    {
        var line = JsonSerializer.Serialize(entry, Json);
        lock (_file) _file.WriteLine(line);
    }

    public void Dispose() => _file.Dispose();
}

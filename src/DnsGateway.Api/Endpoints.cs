using MsDnsp;

namespace DnsGateway.Api;

/// <summary>Stops the request with a problem response.</summary>
public sealed class ApiException(int status, string title, string? detail = null) : Exception(title)
{
    public int Status { get; } = status;
    public string? Detail { get; } = detail;
}

public sealed class Endpoints(GatewayOptions options, AccessPolicy access, DnsConnections dns, AuditLog audit)
{
    public static void Map(IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api/v1/servers").RequireAuthorization();
        api.MapGet("", (HttpContext c, Endpoints e) => e.ListServers(c));
        api.MapGet("{server}/zones", (string server, HttpContext c, Endpoints e) => e.ListZones(c, server));
        api.MapPost("{server}/zones", (string server, ZoneRequest body, HttpContext c, Endpoints e) => e.CreateZone(c, server, body));
        api.MapGet("{server}/zones/{zone}", (string server, string zone, HttpContext c, Endpoints e) => e.GetZone(c, server, zone));
        api.MapDelete("{server}/zones/{zone}", (string server, string zone, string? confirm, HttpContext c, Endpoints e) => e.DeleteZone(c, server, zone, confirm));
        api.MapGet("{server}/zones/{zone}/records", (string server, string zone, string? name, string? type, int? skip, int? take, HttpContext c, Endpoints e) =>
            e.ListRecords(c, server, zone, name, type, skip ?? 0, take ?? 1000));
        api.MapPost("{server}/zones/{zone}/records", (string server, string zone, RecordRequest body, HttpContext c, Endpoints e) => e.AddRecord(c, server, zone, body));
        api.MapGet("{server}/zones/{zone}/records/{id}", (string server, string zone, string id, HttpContext c, Endpoints e) => e.GetRecord(c, server, zone, id));
        api.MapPut("{server}/zones/{zone}/records/{id}", (string server, string zone, string id, RecordRequest body, HttpContext c, Endpoints e) => e.ReplaceRecord(c, server, zone, id, body));
        api.MapDelete("{server}/zones/{zone}/records/{id}", (string server, string zone, string id, bool? updatePtr, HttpContext c, Endpoints e) => e.DeleteRecord(c, server, zone, id, updatePtr ?? false));
    }

    // ---- servers and zones ----

    private IResult ListServers(HttpContext c) =>
        Results.Ok(options.Servers.Where(s => access.CanSeeServer(c.User, s.Key)).Select(s => new { name = s.Key, host = s.Value.Host }));

    private async Task<IResult> ListZones(HttpContext c, string server)
    {
        RequireServer(c, server);
        var zones = await dns.ReadAsync(server, (d, ct) => d.GetZonesAsync(ct), c.RequestAborted);
        return Results.Ok(zones.Where(z => access.For(c.User, server, z.Name) >= Permission.Read));
    }

    private async Task<IResult> GetZone(HttpContext c, string server, string zone)
    {
        zone = Require(c, server, zone, Permission.Read);
        return Results.Ok(await dns.ReadAsync(server, (d, ct) => d.GetZoneAsync(zone, ct), c.RequestAborted));
    }

    private async Task<IResult> CreateZone(HttpContext c, string server, ZoneRequest body)
    {
        if (body.Name is null == body.NetworkId is null) throw new ArgumentException("Give either 'name' or 'networkId'.");
        var zone = Require(c, server, body.Name ?? DnsName.ReverseZone(body.NetworkId!), Permission.ZoneAdmin);
        var update = body.DynamicUpdate ?? (body.Storage == ZoneStorage.File ? DynamicUpdate.None : DynamicUpdate.Secure);
        var create = new ZoneCreateOptions(zone, body.Storage, update, body.Aging, body.FileName, body.AdminMail);
        var warning = await Change(c, "zone.create", server, zone, null, create, (d, ct) => d.CreatePrimaryZoneAsync(create, ct));
        var created = await dns.ReadAsync(server, (d, ct) => d.GetZoneAsync(zone, ct), c.RequestAborted);
        return Results.Created($"/api/v1/servers/{server}/zones/{Uri.EscapeDataString(zone)}", created with { Warning = warning });
    }

    private async Task<IResult> DeleteZone(HttpContext c, string server, string zone, string? confirm)
    {
        zone = Require(c, server, zone, Permission.ZoneAdmin);
        if (access.IsProtected(zone)) throw new ApiException(403, "This zone is protected", "It matches Gateway:ProtectedZones and cannot be deleted through the API.");
        if (!string.Equals(confirm?.TrimEnd('.'), zone, StringComparison.OrdinalIgnoreCase))
            throw new ApiException(400, "Confirmation needed", $"This deletes the zone and all its records. Repeat the request with ?confirm={zone}");
        var current = await dns.ReadAsync(server, (d, ct) => d.GetZoneAsync(zone, ct), c.RequestAborted);
        await Change(c, "zone.delete", server, zone, current, null, async (d, ct) => { await d.DeleteZoneAsync(current, ct); return true; });
        return Results.NoContent();
    }

    // ---- records ----

    private async Task<IResult> ListRecords(HttpContext c, string server, string zone, string? name, string? type, int skip, int take)
    {
        zone = Require(c, server, zone, Permission.Read);
        if (skip < 0 || take is < 1 or > 10000) throw new ArgumentException("'skip' must be 0 or more, and 'take' between 1 and 10000.");
        var typeCode = type is null ? (ushort?)null : RecordCodec.ParseType(type);
        var records = await dns.ReadAsync(server, (d, ct) => name is null ? d.GetRecordsAsync(zone, ct) : d.GetRecordsAsync(zone, name, ct), c.RequestAborted);
        var match = records.Where(r => typeCode is null || r.Type == typeCode)
            .OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.Type).ThenBy(r => Convert.ToHexString(r.Data)).ToList();
        return Results.Ok(new { total = match.Count, skip, take, items = match.Skip(skip).Take(take).Select(r => RecordResponse.From(r, zone)) });
    }

    private async Task<IResult> GetRecord(HttpContext c, string server, string zone, string id)
    {
        zone = Require(c, server, zone, Permission.Read);
        return Record(c, await Find(c, server, zone, id), zone);
    }

    private async Task<IResult> AddRecord(HttpContext c, string server, string zone, RecordRequest body)
    {
        zone = Require(c, server, zone, Permission.Write);
        var add = Build(body, DnsName.Node(body.Name, zone));
        using var _ = await LockName(server, zone, add.Name, c.RequestAborted);
        var warning = await Change(c, "record.add", server, zone, null, RecordResponse.From(add, zone),
            (d, ct) => d.AddRecordAsync(zone, add, Ptr(body.UpdatePtr), ct));
        var response = RecordResponse.From(add, zone, warning);
        c.Response.Headers.ETag = response.Etag;
        return Results.Created($"/api/v1/servers/{server}/zones/{Uri.EscapeDataString(zone)}/records/{response.Id}", response);
    }

    private async Task<IResult> ReplaceRecord(HttpContext c, string server, string zone, string id, RecordRequest body)
    {
        zone = Require(c, server, zone, Permission.Write);
        using var _ = await LockName(server, zone, RecordId.NameOf(id), c.RequestAborted);
        var current = await Find(c, server, zone, id);
        CheckIfMatch(c, current);
        if (body.Name is not null && !DnsName.Node(body.Name, zone).Equals(current.Name, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("A record cannot be renamed. Add a new one and delete this one.");
        var updated = Build(body, current.Name);
        if (updated.Type != current.Type) throw new ArgumentException("The record type cannot be changed.");
        var warning = await Change(c, "record.replace", server, zone, RecordResponse.From(current, zone), RecordResponse.From(updated, zone),
            (d, ct) => d.ReplaceRecordAsync(zone, current, updated, Ptr(body.UpdatePtr), ct));
        return Record(c, updated, zone, warning);
    }

    private async Task<IResult> DeleteRecord(HttpContext c, string server, string zone, string id, bool updatePtr)
    {
        zone = Require(c, server, zone, Permission.Write);
        using var _ = await LockName(server, zone, RecordId.NameOf(id), c.RequestAborted);
        var current = await Find(c, server, zone, id);
        CheckIfMatch(c, current);
        if (!RecordCodec.Writable.Contains(RecordCodec.TypeName(current.Type)))
            throw new ArgumentException($"Records of type {RecordCodec.TypeName(current.Type)} cannot be deleted through the API.");
        await Change(c, "record.delete", server, zone, RecordResponse.From(current, zone), null,
            (d, ct) => d.DeleteRecordAsync(zone, current, Ptr(updatePtr), ct));
        return Results.NoContent();
    }

    // ---- helpers ----

    /// <summary>Lets one change at a time check and update a name. Covers this gateway process only, not other tools or instances.</summary>
    private readonly SemaphoreSlim[] _nameLocks = Enumerable.Range(0, 256).Select(_ => new SemaphoreSlim(1)).ToArray();

    private async Task<IDisposable> LockName(string server, string zone, string name, CancellationToken ct)
    {
        var slot = _nameLocks[(uint)StringComparer.OrdinalIgnoreCase.GetHashCode($"{server}|{zone}|{DnsName.Node(name, zone)}") % 256];
        await slot.WaitAsync(ct);
        return new Releaser(slot);
    }

    private sealed class Releaser(SemaphoreSlim slot) : IDisposable { public void Dispose() => slot.Release(); }

    private static DnsRecord Build(RecordRequest body, string node)
    {
        if (body.Data is null) throw new ArgumentException("'data' is required.");
        if (body.Ttl > int.MaxValue) throw new ArgumentException("'ttl' is too large.");
        var type = RecordCodec.ParseType(body.Type);
        return new DnsRecord(node, type, body.Ttl, RecordCodec.Encode(RecordCodec.TypeName(type), body.Data));
    }

    private async Task<DnsRecord> Find(HttpContext c, string server, string zone, string id)
    {
        var name = DnsName.Node(RecordId.NameOf(id), zone);
        var records = await dns.ReadAsync(server, (d, ct) => d.GetRecordsAsync(zone, name, ct), c.RequestAborted);
        return records.FirstOrDefault(r => RecordId.Make(r) == id)
            ?? throw new ApiException(404, "Record not found", "It does not exist, or its data has changed since you read it.");
    }

    private static void CheckIfMatch(HttpContext c, DnsRecord current)
    {
        var want = c.Request.Headers.IfMatch.ToString();
        if (want is not ("" or "*") && want != RecordId.Etag(current))
            throw new ApiException(412, "The record has changed", "Its ETag no longer matches. Read it again before you change it.");
    }

    private static IResult Record(HttpContext c, DnsRecord r, string zone, string? warning = null)
    {
        c.Response.Headers.ETag = RecordId.Etag(r);
        return Results.Ok(RecordResponse.From(r, zone, warning));
    }

    private static PtrHandling Ptr(bool update) => update ? PtrHandling.Update : PtrHandling.Keep;

    private void RequireServer(HttpContext c, string server)
    {
        // Same answer for "unknown" and "not allowed", so callers cannot probe for server names.
        if (!options.Servers.ContainsKey(server) || !access.CanSeeServer(c.User, server))
            throw new ApiException(404, "Server not found", "It is not configured, or you have no access to it.");
    }

    private string Require(HttpContext c, string server, string zone, Permission needed)
    {
        RequireServer(c, server);
        zone = DnsName.Zone(zone);
        if (access.For(c.User, server, zone) < needed) throw new ApiException(403, "Not allowed", $"You need {needed} permission for zone '{zone}'.");
        return zone;
    }

    private async Task<T> Change<T>(HttpContext c, string action, string server, string zone, object? before, object? after,
        Func<DnsServerClient, CancellationToken, Task<T>> call)
    {
        var id = audit.Begin(c, action, server, zone, before, after);
        try
        {
            var result = await dns.WriteAsync(server, call);
            audit.End(id, "ok", result as string);
            return result;
        }
        catch (Exception e)
        {
            var known = e is DnsServerException or MsDnsp.Rpc.RpcFaultException or ArgumentException or DnsUnavailableException { OutcomeUnknown: false };
            audit.End(id, known ? "failed" : "unknown", e.Message);
            throw;
        }
    }
}

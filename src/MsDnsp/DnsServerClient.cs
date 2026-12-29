using MsDnsp.Rpc;
using MsDnsp.Security;

namespace MsDnsp;

public sealed record DnsServerOptions
{
    public required string Host { get; init; }
    /// <summary>Fixed RPC port, or null to ask the endpoint mapper on TCP 135.</summary>
    public int? Port { get; init; }
    /// <summary>Kerberos service class. "host" works for every domain member.</summary>
    public string ServiceClass { get; init; } = "host";
}

/// <summary>MS-DNSP client over one authenticated, encrypted RPC connection. Not thread-safe.</summary>
public sealed class DnsServerClient : IDisposable
{
    private static readonly Guid Interface = new("50abc2a4-574d-40b3-9d66-ee4fd5fba076");
    private const uint ClientVersion = 0x00070000;
    private const uint TypeNull = 0, TypeDword = 1, TypeNameAndParam = 15, TypeZone = 0x15, TypeZoneList = 0x1B, TypeZoneCreate = 0x28;
    private const uint ViewAuthority = 1, ViewGlue = 4, ViewNoChildren = 0x10000;
    private const uint FlagCreatePtr = 0x02000000, FlagKeepPtr = 0x00200000;
    // The spec does not say how filter bits combine, so each zone type is requested on its own.
    private static readonly uint[] ZoneFilters = [0x01 /*primary*/, 0x02 /*secondary*/, 0x80 /*stub*/, 0x40 /*forwarder*/];

    private readonly DceRpcConnection _rpc;
    private readonly string _host;

    private DnsServerClient(DceRpcConnection rpc, string host) { _rpc = rpc; _host = host; }

    public bool Broken => _rpc.Broken;
    public bool IsStale() => _rpc.IsStale();
    public DateTime CreatedUtc => _rpc.CreatedUtc;
    public DateTime LastUsedUtc => _rpc.LastUsedUtc;

    public static async Task<DnsServerClient> ConnectAsync(DnsServerOptions o, CancellationToken ct = default)
    {
        var port = o.Port ?? await EndpointMapper.ResolveAsync(o.Host, Interface, 5, 0, ct);
        var rpc = await DceRpcConnection.ConnectAsync(o.Host, port, Interface, 5, 0,
            () => RpcSecurity.CreateKerberos(o.ServiceClass, o.Host), ct);
        return new DnsServerClient(rpc, o.Host);
    }

    // ---- zones ----

    public async Task<List<DnsZone>> GetZonesAsync(CancellationToken ct = default)
    {
        var all = new Dictionary<string, DnsZone>(StringComparer.OrdinalIgnoreCase);
        foreach (var filter in ZoneFilters)
            foreach (var zone in await EnumZonesAsync(filter, ct))
                all.TryAdd(zone.Name, zone);
        return all.Values.OrderBy(z => z.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private async Task<List<DnsZone>> EnumZonesAsync(uint filter, CancellationToken ct)
    {
        var w = Start(null);
        w.UniqueStringA("EnumZones");
        w.U32(TypeDword); w.U32(TypeDword); w.U32(filter);
        var r = new NdrReader(await _rpc.CallAsync(7, w.ToArray(), ct));
        var zones = new List<DnsZone>();
        if (Union(r) == TypeZoneList && r.U32() != 0)
        {
            var max = r.Count(4);
            r.U32(); r.U32();
            var count = r.U32();
            if (count != max) throw new RpcProtocolException("Inconsistent zone list in the server's reply.");
            var present = 0;
            for (var i = 0; i < max; i++) if (r.U32() != 0) present++;
            for (var i = 0; i < present; i++) zones.Add(ReadZone(r));
        }
        Check(r, "List zones");
        return zones;
    }

    public async Task<DnsZone> GetZoneAsync(string zone, CancellationToken ct = default)
    {
        zone = DnsName.Zone(zone);
        var w = Start(zone);
        w.UniqueStringA("Zone");
        var r = new NdrReader(await _rpc.CallAsync(6, w.ToArray(), ct));
        DnsZone? result = null;
        if (Union(r) == TypeZone && r.U32() != 0) result = ReadZone(r);
        else if (r.Remaining > 4) r.U32();
        Check(r, $"Read zone {zone}");
        return result ?? throw new DnsServerException(DnsServerException.ZoneDoesNotExist, $"Read zone {zone}");
    }

    /// <summary>
    /// Creates a primary zone. Returns a warning if the zone was created but a setting could not be applied.
    /// Windows ignores the dynamic update setting in the create request, so it is checked and set afterwards, as DNS Manager users would.
    /// </summary>
    public async Task<string?> CreatePrimaryZoneAsync(ZoneCreateOptions o, CancellationToken ct = default)
    {
        var name = DnsName.Zone(o.Name);
        var ds = o.Storage != ZoneStorage.File;
        if (o.Storage == ZoneStorage.CustomPartition) throw new ArgumentException("Custom partitions are not supported.");
        if (!ds && o.DynamicUpdate == DynamicUpdate.Secure) throw new ArgumentException("Secure dynamic updates need an AD-integrated zone.");
        if (ds && o.FileName is not null) throw new ArgumentException("A file name is only valid for a file-backed zone.");
        var file = ds ? null : o.FileName ?? name + ".dns";
        if (file is not null && (file.IndexOfAny(['\\', '/', ':', '*', '?', '"', '<', '>', '|', '\0']) >= 0 || file.Contains("..")))
            throw new ArgumentException("The zone file name must be a plain file name.");
        var admin = o.AdminMail is null ? null : DnsName.Target(o.AdminMail.Replace('@', '.'));

        // The spec requires the partition name for an AD-integrated zone. Take it from a zone already stored there.
        string? partition = null;
        if (o.Storage is ZoneStorage.Domain or ZoneStorage.Forest)
            partition = (await GetZonesAsync(ct)).FirstOrDefault(z => z.Storage == o.Storage && !string.IsNullOrEmpty(z.DirectoryPartition))?.DirectoryPartition;
        await SendZoneCreateAsync(new ZoneCreateWire
        {
            Name = name, DynamicUpdate = (uint)o.DynamicUpdate, Aging = o.Aging, DataFile = file, DsIntegrated = ds, Admin = admin,
            SecureSecondaries = ds ? 3u : 1,             // zone transfers: none for AD zones, name servers only for file zones
            DpFlags = o.Storage switch { ZoneStorage.Domain => 4u, ZoneStorage.Forest => 8, ZoneStorage.Legacy => 2, _ => 0 },
            Partition = partition
        }, ct);

        try
        {
            var made = await GetZoneAsync(name, ct);
            if (made.DynamicUpdate != o.DynamicUpdate) await SetZonePropertyAsync(name, "AllowUpdate", (uint)o.DynamicUpdate, ct);
            if (made.AgingEnabled != o.Aging) await SetZonePropertyAsync(name, "Aging", o.Aging ? 1u : 0, ct);
            made = await GetZoneAsync(name, ct);
            // Aging is not checked here: Samba accepts the setting but does not report it in this structure.
            return made.DynamicUpdate == o.DynamicUpdate ? null
                : $"The zone was created, but the server kept dynamic updates at {made.DynamicUpdate}.";
        }
        catch (DnsServerException e) { return $"The zone was created, but its settings could not be applied: {e.Message}"; }
    }

    private async Task SetZonePropertyAsync(string zone, string property, uint value, CancellationToken ct)
    {
        var w = Start(zone);
        w.U32(0);
        w.UniqueStringA("ResetDwordProperty");
        w.U32(TypeNameAndParam); w.U32(TypeNameAndParam);
        w.Pointer(true);
        w.U32(value);
        w.UniqueStringA(property);
        Check(new NdrReader(await _rpc.CallAsync(5, w.ToArray(), ct)), $"Set {property} on zone {zone}");
    }

    /// <summary>The fields of DNS_RPC_ZONE_CREATE_INFO that this library sets.</summary>
    internal sealed record ZoneCreateWire
    {
        public required string Name { get; init; }
        public uint DynamicUpdate { get; init; }
        public bool Aging { get; init; }
        public string? DataFile { get; init; }
        public bool DsIntegrated { get; init; }
        public bool LoadExisting { get; init; }
        public string? Admin { get; init; }
        public uint SecureSecondaries { get; init; }
        public uint Notify { get; init; } = 1;
        public uint DpFlags { get; init; }
        public string? Partition { get; init; }
        /// <summary>Use the older DOTNET structure version. The layout is the same when both address lists are empty.</summary>
        public bool DotNetVersion { get; init; }
    }

    internal async Task SendZoneCreateAsync(ZoneCreateWire z, CancellationToken ct)
    {
        var w = Start(null, z.DotNetVersion ? 0x00060000u : ClientVersion);
        var type = z.DotNetVersion ? 0x1Au : TypeZoneCreate;
        w.U32(0);
        w.UniqueStringA("ZoneCreate");
        w.U32(type); w.U32(type);
        w.Pointer(true);
        w.U32(z.DotNetVersion ? 1u : 2); w.U32(0);       // structure version, reserved
        w.Pointer(true);                                 // pszZoneName
        w.U32((uint)DnsZoneType.Primary);
        w.U32(z.DynamicUpdate);
        w.U32(z.Aging ? 1u : 0);
        w.U32(0);                                        // dwFlags
        w.Pointer(z.DataFile is not null);
        w.U32(z.DsIntegrated ? 1u : 0);
        w.U32(z.LoadExisting ? 1u : 0);
        w.Pointer(z.Admin is not null);
        w.U32(0); w.U32(0);                              // masters, secondaries
        w.U32(z.SecureSecondaries);
        w.U32(z.Notify);
        w.U32(0); w.U32(0);                              // forwarder settings
        w.U32(z.DpFlags);
        w.Pointer(z.Partition is not null);
        for (var i = 0; i < 32; i++) w.U32(0);
        w.StringA(z.Name);
        if (z.DataFile is not null) w.StringA(z.DataFile);
        if (z.Admin is not null) w.StringA(z.Admin);
        if (z.Partition is not null) w.StringA(z.Partition);
        Check(new NdrReader(await _rpc.CallAsync(5, w.ToArray(), ct)), $"Create zone {z.Name}");
    }

    /// <summary>Deletes a zone. An AD-integrated zone is deleted from the directory, so from every DNS server that holds it.</summary>
    public async Task DeleteZoneAsync(DnsZone zone, CancellationToken ct = default)
    {
        var name = DnsName.Zone(zone.Name);
        var w = Start(name);
        w.U32(0);
        w.UniqueStringA(zone.IsDsIntegrated ? "DeleteZoneFromDs" : "DeleteZone");
        w.U32(TypeNull); w.U32(TypeNull); w.U32(0);
        Check(new NdrReader(await _rpc.CallAsync(5, w.ToArray(), ct)), $"Delete zone {name}");
    }

    // ---- records ----

    /// <summary>Reads every record in a zone, walking the name tree.</summary>
    public async Task<List<DnsRecord>> GetRecordsAsync(string zone, CancellationToken ct = default)
    {
        zone = DnsName.Zone(zone);
        var result = new List<DnsRecord>();
        var pending = new Stack<string>(["@"]);
        while (pending.TryPop(out var parent))
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string? resume = null;
            while (true)
            {
                var (nodes, more) = await EnumAsync(zone, parent, resume, ViewAuthority | ViewGlue, ct);
                string? last = null;
                foreach (var node in nodes)
                {
                    // The queried node comes first, with an empty name. Pages can overlap by one node.
                    if (!seen.Add(node.Name)) continue;
                    if (node.Name.Length == 0) { Add(node, parent); continue; }
                    last = node.Name;
                    var name = parent == "@" ? node.Name : $"{node.Name}.{parent}";
                    if (node.ChildCount > 0) pending.Push(name);   // read again as a parent, which returns its own records too
                    else Add(node, name);
                }
                if (!more) break;
                resume = last ?? throw new RpcProtocolException("The server reported more records but did not advance.");
            }
        }
        return result;

        void Add(RecordBuffer.Node node, string name) =>
            result.AddRange(node.Records.Where(x => x.Type != 0).Select(x => x with { Name = name }));
    }

    /// <summary>Reads the records of one name. Returns an empty list if the name does not exist.</summary>
    public async Task<List<DnsRecord>> GetRecordsAsync(string zone, string node, CancellationToken ct = default)
    {
        zone = DnsName.Zone(zone);
        node = DnsName.Node(node, zone);
        try
        {
            var (nodes, _) = await EnumAsync(zone, node, null, ViewAuthority | ViewGlue | ViewNoChildren, ct);
            return nodes.Take(1).SelectMany(n => n.Records).Where(r => r.Type != 0).Select(r => r with { Name = node }).ToList();
        }
        catch (DnsServerException e) when (e.Code == DnsServerException.NameDoesNotExist) { return []; }
    }

    private async Task<(List<RecordBuffer.Node> Nodes, bool More)> EnumAsync(string zone, string node, string? startChild, uint view, CancellationToken ct)
    {
        var w = Start(zone);
        w.UniqueStringA(node);
        w.UniqueStringA(startChild);
        w.U16(0xFF);                                     // DNS_TYPE_ALL
        w.U32(view);
        w.U32(0); w.U32(0);                              // reserved filters
        var r = new NdrReader(await _rpc.CallAsync(8, w.ToArray(), ct));
        r.U32();
        byte[] buffer = [];
        if (r.U32() != 0) buffer = r.Bytes(r.Count()).ToArray();
        var status = r.U32();
        if (status is not (0 or DnsServerException.MoreData)) throw new DnsServerException(status, $"Read records of {node} in {zone}");
        return (RecordBuffer.Parse(buffer), status == DnsServerException.MoreData);
    }

    // Windows reports success when the record to replace or delete is not there (a replace then simply adds), and adding a CNAME
    // silently deletes the existing one. So each change first reads the name and checks. The protocol has no locks, so another
    // tool can still change the record in the moment between the check and the update.

    /// <summary>Adds a record. Fails if it exists. Returns a warning if the record was saved but its PTR was not.</summary>
    public async Task<string?> AddRecordAsync(string zone, DnsRecord add, PtrHandling ptr, CancellationToken ct = default)
    {
        var existing = await GetRecordsAsync(zone, add.Name, ct);
        if (existing.Any(r => RecordCodec.SameData(r, add))) throw new DnsServerException(DnsServerException.RecordAlreadyExists, $"Add {add.Name} in {zone}");
        if (add.Type == 5 && existing.Any(r => r.Type == 5)) throw new DnsServerException(DnsServerException.NodeIsCname, $"Add {add.Name} in {zone}");
        return await UpdateAsync(zone, add.Name, add, null, ptr, ct);
    }

    /// <summary>Deletes exactly this record. Fails if it has changed since it was read.</summary>
    public async Task<string?> DeleteRecordAsync(string zone, DnsRecord delete, PtrHandling ptr, CancellationToken ct = default)
    {
        var stored = Stored(await GetRecordsAsync(zone, delete.Name, ct), delete, zone);
        return await UpdateAsync(zone, delete.Name, null, stored, ptr, ct);
    }

    /// <summary>Replaces one record in a single server call. Fails if it has changed since it was read. The name must stay the same.</summary>
    public async Task<string?> ReplaceRecordAsync(string zone, DnsRecord current, DnsRecord updated, PtrHandling ptr, CancellationToken ct = default)
    {
        var existing = await GetRecordsAsync(zone, current.Name, ct);
        var stored = Stored(existing, current, zone);
        if (existing.Any(r => !ReferenceEquals(r, stored) && RecordCodec.SameData(r, updated)))
            throw new DnsServerException(DnsServerException.RecordAlreadyExists, $"Replace {current.Name} in {zone}");
        return await UpdateAsync(zone, current.Name, updated, stored, ptr, ct);
    }

    private static DnsRecord Stored(List<DnsRecord> existing, DnsRecord wanted, string zone) =>
        existing.FirstOrDefault(r => RecordCodec.SameData(r, wanted))
        ?? throw new DnsServerException(DnsServerException.RecordDoesNotExist, $"Change {wanted.Name} in {zone}");

    private async Task<string?> UpdateAsync(string zone, string node, DnsRecord? add, DnsRecord? delete, PtrHandling ptr, CancellationToken ct)
    {
        zone = DnsName.Zone(zone);
        node = DnsName.Node(node, zone);
        var w = Start(zone);
        w.StringA(node);                                 // [string] without unique: no referent
        Record(w, add, ptr);
        Record(w, delete, ptr);
        var r = new NdrReader(await _rpc.CallAsync(9, w.ToArray(), ct));
        var status = r.U32();
        if (status == DnsServerException.PtrCreateFailed) return DnsServerException.Describe(status);
        if (status != 0) throw new DnsServerException(status, $"Update {node} in {zone}");
        return null;
    }

    private static void Record(NdrWriter w, DnsRecord? r, PtrHandling ptr)
    {
        if (!w.Pointer(r is not null)) return;
        var address = r!.Type is 1 or 28;
        w.U32((uint)r.Data.Length);
        w.U16((ushort)r.Data.Length);
        w.U16(r.Type);
        w.U32(!address ? 0 : ptr == PtrHandling.Update ? FlagCreatePtr : FlagKeepPtr);
        w.U32(0);                                        // serial: set by the server
        w.U32(r.Ttl);
        w.U32(0); w.U32(0);                              // timestamp 0 = static, reserved
        w.Bytes(r.Data);
    }

    // ---- shared ----

    private NdrWriter Start(string? zone, uint version = ClientVersion)
    {
        var w = new NdrWriter();
        w.U32(version);
        w.U32(0);
        w.UniqueStringW(_host);
        w.UniqueStringA(zone);
        return w;
    }

    private static uint Union(NdrReader r)
    {
        var type = r.U32();
        if (r.U32() != type) throw new RpcProtocolException("Inconsistent type in the server's reply.");
        return type;
    }

    private static void Check(NdrReader r, string operation)
    {
        var status = r.U32();
        if (status != 0) throw new DnsServerException(status, operation);
    }

    private static DnsZone ReadZone(NdrReader r)
    {
        r.U32(); r.U32();
        var hasName = r.U32() != 0;
        var flags = r.U32();
        var type = (DnsZoneType)r.U8();
        r.U8();
        var dp = r.U32();
        var hasDp = r.U32() != 0;
        var name = hasName ? r.StringW() : "";
        var partition = hasDp ? r.StringA() : null;
        var ds = (flags & 0x10) != 0;
        var storage = !ds ? ZoneStorage.File : (dp & 4) != 0 ? ZoneStorage.Domain : (dp & 8) != 0 ? ZoneStorage.Forest
            : (dp & 2) != 0 ? ZoneStorage.Legacy : ZoneStorage.CustomPartition;
        // Not every server sets the reverse flag, and the spec defines a reverse zone by its name.
        var reverse = (flags & 4) != 0 || name.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase);
        return new DnsZone(name, type, reverse, ds, (flags & 8) != 0, (flags & 1) != 0, (flags & 0x100) != 0, (flags & 0x20) != 0,
            (DynamicUpdate)(flags >> 6 & 3), storage, partition);
    }

    public void Dispose() => _rpc.Dispose();
}

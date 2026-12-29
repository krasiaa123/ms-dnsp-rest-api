// Plain console tests, so the solution builds without NuGet.
//   dotnet run --project tests/MsDnsp.Tests                       offline tests
//   dotnet run --project tests/MsDnsp.Tests -- dc1.lab.test       plus live tests (creates and deletes its own zones)
//   ... -- dc1.lab.test --zone gwtestnative.local             live tests in an empty zone you made; it is DELETED at the end
using System.Text;
using MsDnsp;

int passed = 0, failed = 0;
async Task Test(string name, Func<Task> body)
{
    try { await body(); passed++; Console.WriteLine($"  ok    {name}"); }
    catch (Exception e) { failed++; Console.WriteLine($"  FAIL  {name}: {e.GetType().Name}: {e.Message}"); }
}
static void Equal<T>(T expected, T actual)
{
    if (!EqualityComparer<T>.Default.Equals(expected, actual)) throw new Exception($"expected '{expected}', got '{actual}'");
}
static void Throws<T>(Action a) where T : Exception
{
    try { a(); } catch (T) { return; }
    throw new Exception($"expected {typeof(T).Name}");
}
static async Task<uint> Code(Func<Task> a)
{
    try { await a(); } catch (DnsServerException e) { return e.Code; }
    return 0;
}

Console.WriteLine("Offline");
await Test("special and unsafe zone names are rejected", () =>
{
    foreach (var bad in new[] { "..AllZones", "..Cache", "..RootHints", "", ".", "a..b", "a b", "x\0y", new string('a', 64) + ".com" })
        Throws<ArgumentException>(() => DnsName.Zone(bad));
    return Task.CompletedTask;
});
await Test("record names cannot leave the zone", () =>
{
    Equal("www", DnsName.Node("www.corp.local.", "corp.local"));
    Equal("@", DnsName.Node("corp.local.", "corp.local"));
    Equal("*.dev", DnsName.Node("*.dev", "corp.local"));
    Throws<ArgumentException>(() => DnsName.Node("www.other.local.", "corp.local"));
    Throws<ArgumentException>(() => DnsName.Node("www.evilcorp.local.", "corp.local"));
    return Task.CompletedTask;
});
await Test("reverse zone names", () =>
{
    Equal("30.20.10.in-addr.arpa", DnsName.ReverseZone("10.20.30.0/24"));
    Equal("8.b.d.0.1.0.0.2.ip6.arpa", DnsName.ReverseZone("2001:db8::/32"));
    Throws<ArgumentException>(() => DnsName.ReverseZone("10.0.0.0/20"));
    return Task.CompletedTask;
});
await Test("record data encoding", () =>
{
    Equal("0A000003", Convert.ToHexString(RecordCodec.Encode("A", new() { Address = "10.0.0.3" })));
    Equal("0A00" + "05" + Convert.ToHexString("m.xy."u8), Convert.ToHexString(RecordCodec.Encode("MX", new() { Preference = 10, Target = "m.xy" })));
    Throws<ArgumentException>(() => RecordCodec.Encode("A", new() { Address = "10.1" }));
    Throws<ArgumentException>(() => RecordCodec.Encode("A", new() { Address = "::1" }));
    Throws<ArgumentException>(() => RecordCodec.Encode("SOA", new()));
    Throws<ArgumentException>(() => RecordCodec.Encode("TXT", new() { Strings = [new string('x', 256)] }));
    Equal("FF", RecordCodec.Decode(16, [0xFF]).Hex);
    return Task.CompletedTask;
});
await Test("malformed server buffers are rejected", () =>
{
    Throws<IOException>(() => RecordBuffer.Parse([0xFF, 0xFF, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    Throws<IOException>(() => RecordBuffer.Parse([13, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    return Task.CompletedTask;
});

if (args.Length > 0)
{
    Console.WriteLine($"Live against {args[0]}");
    var ct = new CancellationTokenSource(TimeSpan.FromMinutes(5)).Token;
    var server = new DnsServerOptions { Host = args[0], Port = args.Length > 1 && int.TryParse(args[1], out var port) ? port : null };
    var zoneArg = Array.IndexOf(args, "--zone");
    var given = zoneArg < 0 ? null : zoneArg + 1 < args.Length ? DnsName.Zone(args[zoneArg + 1]) : "";
    if (given is not null && !given.StartsWith("gwtest", StringComparison.OrdinalIgnoreCase))
    {
        Console.WriteLine("--zone needs a zone whose name starts with 'gwtest', because the test deletes it.");
        return 1;
    }
    var dns = await DnsServerClient.ConnectAsync(server, ct);
    var zone = given ?? $"gwtest{Environment.ProcessId}.local";
    var before = (await dns.GetZonesAsync(ct)).Count;
    DnsRecord Rec(string name, string type, RecordData d, uint ttl = 300) => new(name, RecordCodec.ParseType(type), ttl, RecordCodec.Encode(type, d));

    await Test("missing zone returns 9601", async () => Equal(DnsServerException.ZoneDoesNotExist, await Code(() => dns.GetZoneAsync("gwtestmissing.local", ct))));
    Console.WriteLine("  Partitions: " + string.Join(", ", (await dns.GetZonesAsync(ct)).Where(z => z.IsDsIntegrated)
        .Select(z => $"{z.Storage}={z.DirectoryPartition ?? "(none)"}").Distinct()));
    if (given is null)
    {
        await Test("create zone", async () =>
        {
            var warning = await dns.CreatePrimaryZoneAsync(new(zone, ZoneStorage.Domain, DynamicUpdate.Secure, Aging: true), ct);
            if (warning is not null) Console.WriteLine($"  WARNING {warning}");
            Equal(before + 1, (await dns.GetZonesAsync(ct)).Count);
        });
        if (args.Contains("--variants") || failed > 0) await TryVariants();
    }
    else
    {
        if (await Code(() => dns.GetZoneAsync(zone, ct)) is not 0 and var missing)
        {
            Console.WriteLine($"Zone {zone} cannot be read (Win32 {missing}). Create it first.");
            return 1;
        }
        // Only an empty zone is safe to use: anything beyond SOA and NS records stops the test.
        var existing = await dns.GetRecordsAsync(zone, ct);
        if (existing.Any(r => r.Type is not (2 or 6)))
        {
            Console.WriteLine($"Zone {zone} is not empty, so the test will not touch it.");
            return 1;
        }
        var z = await dns.GetZoneAsync(zone, ct);
        Console.WriteLine($"  Zone as the server reports it: {z}");
    }
    if (await Code(() => dns.GetZoneAsync(zone, ct)) != 0)
    {
        Console.WriteLine($"There is no test zone, so the record tests were skipped. Nothing was left behind.\n{passed} passed, {failed} failed");
        return 1;
    }
    if (given is null) await Test("zone settings read back", async () =>
    {
        var z = await dns.GetZoneAsync(zone, ct);
        Equal((zone, DnsZoneType.Primary, true, ZoneStorage.Domain, DynamicUpdate.Secure), (z.Name, z.Type, z.IsDsIntegrated, z.Storage, z.DynamicUpdate));
        Console.WriteLine($"  Aging was requested, and the server reports: {z.AgingEnabled}");
    });
    await Test("creating it again fails with 'already exists'", async () =>
    {
        var code = await Code(() => dns.CreatePrimaryZoneAsync(new(zone, ZoneStorage.Domain), ct));
        if (code is not (DnsServerException.ZoneAlreadyExists or DnsServerException.DsZoneAlreadyExists)) throw new Exception($"got {code}");
    });

    // Diagnosis: sends the other valid encodings of the same request until the server accepts one, and keeps that zone for the remaining tests.
    async Task TryVariants()
    {
        if (await Code(() => dns.GetZoneAsync(zone, ct)) == 0) await dns.DeleteZoneAsync(await dns.GetZoneAsync(zone, ct), ct);
        var partition = (await dns.GetZonesAsync(ct)).FirstOrDefault(z => z.Storage == ZoneStorage.Domain)?.DirectoryPartition;
        var b = new DnsServerClient.ZoneCreateWire { Name = zone, DynamicUpdate = 2, DsIntegrated = true, SecureSecondaries = 3, DpFlags = 4, Partition = partition };
        var variants = new (string Label, DnsServerClient.ZoneCreateWire Wire)[]
        {
            ("flag + partition", b),
            ("flag + partition + load existing", b with { LoadExisting = true }),
            ("flag only", b with { Partition = null }),
            ("flag only + load existing", b with { Partition = null, LoadExisting = true }),
            ("partition only", b with { DpFlags = 0 }),
            ("partition with final dot", b with { Partition = partition + "." }),
            ("flag + partition + admin", b with { Admin = "hostmaster." + zone + "." }),
            ("flag + partition + data file", b with { DataFile = zone + ".dns" }),
            ("flag + partition, all else default", b with { DynamicUpdate = 0, SecureSecondaries = 0, Notify = 0 }),
            ("flag only, all else default, load existing", b with { DynamicUpdate = 0, SecureSecondaries = 0, Notify = 0, Partition = null, LoadExisting = true }),
            ("plain zone name", b with { Name = $"gwtest{Environment.ProcessId}" }),
            ("zone name with final dot", b with { Name = zone + "." }),
            ("older structure, flag + partition", b with { DotNetVersion = true }),
            ("older structure, flag only", b with { DotNetVersion = true, Partition = null })
        };
        Console.WriteLine("  Trying other encodings of zone creation:");
        foreach (var (label, wire) in variants)
        {
            string result;
            try { await dns.SendZoneCreateAsync(wire, ct); result = "ACCEPTED"; }
            catch (DnsServerException e) { result = $"refused, Win32 {e.Code}"; }
            catch (Exception e) { result = $"{e.GetType().Name}: {e.Message}"; }
            Console.WriteLine($"    {label}: {result}");
            if (dns.Broken) { dns.Dispose(); dns = await DnsServerClient.ConnectAsync(server, ct); }
            if (result == "ACCEPTED" && wire.Name.TrimEnd('.') != zone) zone = wire.Name;
            if (result == "ACCEPTED") break;
        }
    }
    var samples = new (string Name, string Type, RecordData Data)[]
    {
        ("web01", "A", new() { Address = "10.20.30.41" }), ("web01", "A", new() { Address = "10.20.30.42" }),
        ("web01", "AAAA", new() { Address = "2001:db8::41" }), ("www", "CNAME", new() { Target = "web01." + zone + "." }),
        ("@", "MX", new() { Preference = 10, Target = "mail." + zone + "." }), ("_sip._tcp", "SRV", new() { Priority = 1, Weight = 2, Port = 5060, Target = "web01." + zone + "." }),
        ("txt", "TXT", new() { Strings = ["v=spf1 -all", "Здравей"] }), ("deep.sub.tree", "A", new() { Address = "10.0.0.1" }), ("tree", "A", new() { Address = "10.0.0.2" })
    };
    foreach (var s in samples)
        await Test($"add and read back {s.Type} {s.Name}", async () =>
        {
            await dns.AddRecordAsync(zone, Rec(s.Name, s.Type, s.Data), PtrHandling.Keep, ct);
            var want = Convert.ToHexString(RecordCodec.Encode(s.Type, s.Data));
            var got = (await dns.GetRecordsAsync(zone, s.Name, ct)).Where(r => RecordCodec.TypeName(r.Type) == s.Type);
            if (!got.Any(r => System.Text.Json.JsonSerializer.Serialize(RecordCodec.Decode(r.Type, r.Data)) == System.Text.Json.JsonSerializer.Serialize(s.Data) && r.Ttl == 300))
                throw new Exception($"{want} not found");
        });
    await Test("adding the same record again fails", async () =>
        Equal(DnsServerException.RecordAlreadyExists, await Code(() => dns.AddRecordAsync(zone, Rec("web01", "A", new() { Address = "10.20.30.41" }), PtrHandling.Keep, ct))));
    await Test("a second CNAME on a name fails", async () =>
        Equal(DnsServerException.NodeIsCname, await Code(() => dns.AddRecordAsync(zone, Rec("www", "CNAME", new() { Target = "other.local." }), PtrHandling.Keep, ct))));
    await Test("full listing finds nested names once", async () =>
    {
        var all = await dns.GetRecordsAsync(zone, ct);
        foreach (var s in samples) Equal(samples.Count(x => x.Name == s.Name && x.Type == s.Type), all.Count(r => r.Name == s.Name && RecordCodec.TypeName(r.Type) == s.Type));
    });
    await Test("replace a record", async () =>
    {
        var cur = (await dns.GetRecordsAsync(zone, "tree", ct)).Single();
        await dns.ReplaceRecordAsync(zone, cur, Rec("tree", "A", new() { Address = "10.0.0.9" }, 600), PtrHandling.Keep, ct);
        var now = (await dns.GetRecordsAsync(zone, "tree", ct)).Single();
        Equal(("10.0.0.9", 600u), (RecordCodec.Decode(now.Type, now.Data).Address!, now.Ttl));
        var code = await Code(() => dns.ReplaceRecordAsync(zone, cur, Rec("tree", "A", new() { Address = "10.0.0.10" }), PtrHandling.Keep, ct));
        Equal(DnsServerException.RecordDoesNotExist, code);
        Equal(1, (await dns.GetRecordsAsync(zone, "tree", ct)).Count);
    });
    await Test("change only the TTL", async () =>
    {
        var cur = (await dns.GetRecordsAsync(zone, "tree", ct)).Single();
        await dns.ReplaceRecordAsync(zone, cur, cur with { Ttl = 1200 }, PtrHandling.Keep, ct);
        var now = (await dns.GetRecordsAsync(zone, "tree", ct)).Single();
        Equal(("10.0.0.9", 1200u), (RecordCodec.Decode(now.Type, now.Data).Address!, now.Ttl));
    });
    await Test("delete a record", async () =>
    {
        var cur = (await dns.GetRecordsAsync(zone, "txt", ct)).Single();
        await dns.DeleteRecordAsync(zone, cur, PtrHandling.Keep, ct);
        Equal(0, (await dns.GetRecordsAsync(zone, "txt", ct)).Count);
        Equal(DnsServerException.RecordDoesNotExist, await Code(() => dns.DeleteRecordAsync(zone, cur, PtrHandling.Keep, ct)));
    });
    await Test("unknown name returns nothing", async () => Equal(0, (await dns.GetRecordsAsync(zone, "nope", ct)).Count));
    await Test("large TXT record (request in several fragments)", async () =>
    {
        var big = new RecordData { Strings = Enumerable.Range(0, 40).Select(i => new string((char)('a' + i % 26), 250)).ToArray() };
        await dns.AddRecordAsync(zone, Rec("big", "TXT", big), PtrHandling.Keep, ct);
        Equal(string.Concat(big.Strings!), string.Concat(RecordCodec.Decode(16, (await dns.GetRecordsAsync(zone, "big", ct)).Single().Data).Strings!));
    });
    await Test("400 names (reply in several fragments)", async () =>
    {
        for (var i = 0; i < 400; i++) await dns.AddRecordAsync(zone, Rec($"host{i:000}", "A", new() { Address = $"10.9.{i / 250}.{i % 250 + 1}" }), PtrHandling.Keep, ct);
        Equal(400, (await dns.GetRecordsAsync(zone, ct)).Count(r => r.Name.StartsWith("host")));
    });
    await Test("delete zone", async () =>
    {
        await dns.DeleteZoneAsync(await dns.GetZoneAsync(zone, ct), ct);
        Equal(DnsServerException.ZoneDoesNotExist, await Code(() => dns.GetZoneAsync(zone, ct)));
    });
    dns.Dispose();
}
Console.WriteLine($"{passed} passed, {failed} failed");
return failed == 0 ? 0 : 1;

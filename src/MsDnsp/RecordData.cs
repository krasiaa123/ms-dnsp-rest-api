using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using MsDnsp.Rpc;

namespace MsDnsp;

/// <summary>Readable form of a record's data. Only the fields that belong to the record type are set.</summary>
public sealed record RecordData
{
    public string? Address { get; init; }
    public string? Target { get; init; }
    public ushort? Preference { get; init; }
    public ushort? Priority { get; init; }
    public ushort? Weight { get; init; }
    public ushort? Port { get; init; }
    public IReadOnlyList<string>? Strings { get; init; }
    public uint? Serial { get; init; }
    public uint? Refresh { get; init; }
    public uint? Retry { get; init; }
    public uint? Expire { get; init; }
    public uint? MinimumTtl { get; init; }
    public string? PrimaryServer { get; init; }
    public string? ResponsiblePerson { get; init; }
    /// <summary>Raw bytes, for record types this library does not decode.</summary>
    public string? Hex { get; init; }
}

/// <summary>Converts record data to and from the RPC format (MS-DNSP 2.2.2.2.4), which is little-endian, unlike the wire and AD formats.</summary>
public static class RecordCodec
{
    private static readonly Dictionary<ushort, string> Names = new()
    {
        [1] = "A", [2] = "NS", [5] = "CNAME", [6] = "SOA", [12] = "PTR", [13] = "HINFO", [15] = "MX", [16] = "TXT", [28] = "AAAA",
        [33] = "SRV", [35] = "NAPTR", [39] = "DNAME", [43] = "DS", [46] = "RRSIG", [47] = "NSEC", [48] = "DNSKEY", [49] = "DHCID",
        [50] = "NSEC3", [51] = "NSEC3PARAM", [52] = "TLSA", [0xFF01] = "WINS", [0xFF02] = "WINSR"
    };
    private static readonly Dictionary<string, ushort> Types = Names.ToDictionary(p => p.Value, p => p.Key, StringComparer.OrdinalIgnoreCase);

    public static readonly IReadOnlySet<string> Writable =
        new HashSet<string>(["A", "AAAA", "CNAME", "DNAME", "NS", "PTR", "MX", "TXT", "SRV"], StringComparer.OrdinalIgnoreCase);

    public static string TypeName(ushort type) => Names.TryGetValue(type, out var n) ? n : $"TYPE{type}";

    public static ushort ParseType(string? name)
    {
        if (name is not null && Types.TryGetValue(name, out var t)) return t;
        if (name is not null && name.StartsWith("TYPE", StringComparison.OrdinalIgnoreCase) && ushort.TryParse(name.AsSpan(4), out t)) return t;
        throw new ArgumentException($"Unknown record type '{name}'.");
    }

    public static byte[] Encode(string type, RecordData d)
    {
        if (!Writable.Contains(type)) throw new ArgumentException($"Records of type '{type}' cannot be written. Supported: {string.Join(", ", Writable)}.");
        switch (type.ToUpperInvariant())
        {
            case "A": return Address(d.Address, AddressFamily.InterNetwork, "IPv4");
            case "AAAA": return Address(d.Address, AddressFamily.InterNetworkV6, "IPv6");
            case "MX": return [.. Le(Need(d.Preference, "preference")), .. Name(d.Target)];
            case "SRV":
                return [.. Le(Need(d.Priority, "priority")), .. Le(Need(d.Weight, "weight")), .. Le(Need(d.Port, "port")), .. Name(d.Target)];
            case "TXT":
                if (d.Strings is not { Count: > 0 }) throw new ArgumentException("TXT needs at least one entry in 'strings'.");
                var s = new MemoryStream();
                foreach (var text in d.Strings) s.Write(Counted(text ?? "", "Each TXT string"));
                if (s.Length > 60000) throw new ArgumentException("The TXT record is too large.");
                return s.ToArray();
            default: return Name(d.Target);
        }
    }

    public static RecordData Decode(ushort type, byte[] data)
    {
        try
        {
            switch (type)
            {
                case 1 when data.Length == 4:
                case 28 when data.Length == 16:
                    return new() { Address = new IPAddress(data).ToString() };
                case 2 or 5 or 12 or 39: return new() { Target = Dotted(data, 0, out _) };
                case 15: return new() { Preference = U16(data, 0), Target = Dotted(data, 2, out _) };
                case 33: return new() { Priority = U16(data, 0), Weight = U16(data, 2), Port = U16(data, 4), Target = Dotted(data, 6, out _) };
                case 16:
                    var list = new List<string>();
                    for (var i = 0; i < data.Length;) list.Add(ReadCounted(data, i, out i));
                    return new() { Strings = list };
                case 6:
                    var primary = Dotted(data, 20, out var next);
                    return new()
                    {
                        Serial = U32(data, 0), Refresh = U32(data, 4), Retry = U32(data, 8), Expire = U32(data, 12), MinimumTtl = U32(data, 16),
                        PrimaryServer = primary, ResponsiblePerson = Dotted(data, next, out _)
                    };
            }
        }
        catch (ArgumentOutOfRangeException) { /* malformed: show the raw bytes */ }
        return new() { Hex = Convert.ToHexString(data) };
    }

    /// <summary>Record data in one fixed form. Servers may store names with or without the final dot and in any case.</summary>
    public static byte[] Canonical(DnsRecord r)
    {
        var type = TypeName(r.Type);
        if (!Writable.Contains(type)) return r.Data;
        try
        {
            var d = Decode(r.Type, r.Data);
            return Encode(type, d with { Target = d.Target?.ToLowerInvariant() });
        }
        catch (ArgumentException) { return r.Data; }
    }

    /// <summary>True if both records have the same type and data. TTL is not compared.</summary>
    public static bool SameData(DnsRecord a, DnsRecord b) => a.Type == b.Type && Canonical(a).AsSpan().SequenceEqual(Canonical(b));

    private static byte[] Address(string? text, AddressFamily family, string label)
    {
        // IPAddress.Parse accepts "10.1" and "0x0a000001"; insist on the normal form.
        if (!IPAddress.TryParse(text, out var ip) || ip.AddressFamily != family || ip.ScopeIdOrZero() != 0
            || family == AddressFamily.InterNetwork && ip.ToString() != text!.Trim())
            throw new ArgumentException($"'{text}' is not a valid {label} address.");
        return ip.GetAddressBytes();
    }

    private static long ScopeIdOrZero(this IPAddress ip) => ip.AddressFamily == AddressFamily.InterNetworkV6 ? ip.ScopeId : 0;
    private static ushort Need(ushort? v, string name) => v ?? throw new ArgumentException($"'{name}' is required.");
    private static byte[] Le(ushort v) => [(byte)v, (byte)(v >> 8)];
    private static byte[] Name(string? target) => Counted(DnsName.Target(target), "The target name");

    private static byte[] Counted(string text, string what)
    {
        var b = Encoding.UTF8.GetBytes(text);
        if (b.Length > 255) throw new ArgumentException($"{what} can be at most 255 bytes.");
        return [(byte)b.Length, .. b];
    }

    private static string ReadCounted(byte[] d, int at, out int next)
    {
        var length = d.AsSpan(at, 1)[0];
        next = at + 1 + length;
        return Encoding.UTF8.GetString(d.AsSpan(at + 1, length));
    }

    private static string Dotted(byte[] d, int at, out int next)
    {
        var n = ReadCounted(d, at, out next).TrimEnd('\0');
        return n.EndsWith('.') ? n : n + ".";
    }

    private static ushort U16(byte[] d, int at) => BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(at, 2));
    private static uint U32(byte[] d, int at) => BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(at, 4));
}

/// <summary>Parses the flat buffer returned by R_DnssrvEnumRecords2: DNS_RPC_NODE headers, each followed by its DNS_RPC_RECORDs.</summary>
public static class RecordBuffer
{
    public sealed record Node(string Name, uint ChildCount, IReadOnlyList<DnsRecord> Records);

    public static List<Node> Parse(byte[] buffer)
    {
        var nodes = new List<Node>();
        var pos = 0;
        while (buffer.Length - pos >= 13)
        {
            var span = buffer.AsSpan(pos);
            int length = BinaryPrimitives.ReadUInt16LittleEndian(span), count = BinaryPrimitives.ReadUInt16LittleEndian(span[2..]);
            var children = BinaryPrimitives.ReadUInt32LittleEndian(span[8..]);
            int nameLength = span[12];
            if (length < 13 + nameLength || length > span.Length) throw new RpcProtocolException("Malformed DNS node in the server's reply.");
            var name = Encoding.UTF8.GetString(span.Slice(13, nameLength)).TrimEnd('\0');
            pos += length + 3 & ~3;
            var records = new List<DnsRecord>(count);
            for (var i = 0; i < count; i++)
            {
                if (buffer.Length - pos < 24) throw new RpcProtocolException("Truncated DNS record in the server's reply.");
                var r = buffer.AsSpan(pos);
                int size = BinaryPrimitives.ReadUInt16LittleEndian(r);
                if (size > r.Length - 24) throw new RpcProtocolException("Truncated DNS record in the server's reply.");
                records.Add(new DnsRecord(name, BinaryPrimitives.ReadUInt16LittleEndian(r[2..]), BinaryPrimitives.ReadUInt32LittleEndian(r[12..]),
                    r.Slice(24, size).ToArray(), BinaryPrimitives.ReadUInt32LittleEndian(r[16..])));
                pos += 24 + size + 3 & ~3;
            }
            nodes.Add(new Node(name, children, records));
        }
        return nodes;
    }
}

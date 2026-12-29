using System.Net;
using System.Text;

namespace MsDnsp;

/// <summary>
/// Name checks. These are a security boundary: MS-DNSP gives special meaning to names such as "..AllZones", "..Cache" and
/// "..RootHints", and a node name ending in a dot can point outside the zone.
/// </summary>
public static class DnsName
{
    public static string Zone(string? name)
    {
        var n = (name ?? "").Trim().TrimEnd('.');
        Check(n, "zone name");
        return n;
    }

    /// <summary>Returns the name relative to the zone, or "@" for the zone root. Accepts a full name if it is inside the zone.</summary>
    public static string Node(string? name, string zone)
    {
        var n = (name ?? "").Trim();
        if (n is "" or "@") return "@";
        if (n.EndsWith('.'))
        {
            n = n[..^1];
            if (n.Equals(zone, StringComparison.OrdinalIgnoreCase)) return "@";
            if (!n.EndsWith("." + zone, StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException($"'{name}' is not inside zone '{zone}'.");
            n = n[..^(zone.Length + 1)];
        }
        Check(n, "record name");
        if (n.Length + zone.Length + 1 > 253) throw new ArgumentException("The full record name is longer than 253 characters.");
        return n;
    }

    /// <summary>A host name in record data. Always treated as fully qualified.</summary>
    public static string Target(string? name)
    {
        var n = (name ?? "").Trim();
        if (n == ".") return n;
        n = n.EndsWith('.') ? n[..^1] : n;
        Check(n, "target name");
        return n + ".";
    }

    public static string Fqdn(string node, string zone) => node == "@" ? zone + "." : $"{node}.{zone}.";

    /// <summary>Turns "10.20.30.0/24" or "2001:db8::/32" into the reverse zone name.</summary>
    public static string ReverseZone(string networkId)
    {
        if (!IPNetwork.TryParse(networkId, out var net)) throw new ArgumentException($"'{networkId}' is not a valid network (example: 10.20.30.0/24).");
        var bytes = net.BaseAddress.GetAddressBytes();
        if (bytes.Length == 4)
        {
            if (net.PrefixLength is not (8 or 16 or 24)) throw new ArgumentException("An IPv4 reverse zone needs a /8, /16 or /24 prefix.");
            return string.Join('.', bytes.Take(net.PrefixLength / 8).Reverse()) + ".in-addr.arpa";
        }
        if (net.PrefixLength is < 4 or > 124 || net.PrefixLength % 4 != 0) throw new ArgumentException("An IPv6 reverse zone needs a prefix that is a multiple of 4.");
        return string.Join('.', Convert.ToHexStringLower(bytes)[..(net.PrefixLength / 4)].Reverse()) + ".ip6.arpa";
    }

    private static void Check(string n, string what)
    {
        if (n.Length == 0) throw new ArgumentException($"The {what} is empty.");
        if (Encoding.UTF8.GetByteCount(n) > 253) throw new ArgumentException($"The {what} is longer than 253 bytes.");
        foreach (var label in n.Split('.'))
        {
            if (label.Length == 0) throw new ArgumentException($"The {what} '{n}' has an empty label.");
            if (Encoding.UTF8.GetByteCount(label) > 63) throw new ArgumentException($"The {what} has a label longer than 63 bytes.");
            foreach (var c in label)
                if (char.IsControl(c) || char.IsWhiteSpace(c) || c is '\\' or '"' or '@' or ';' or '(' or ')')
                    throw new ArgumentException($"The {what} '{n}' contains a character that is not allowed.");
        }
    }
}

using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using MsDnsp;

namespace DnsGateway.Api;

public sealed record ZoneRequest(string? Name, string? NetworkId, ZoneStorage Storage = ZoneStorage.Domain,
    DynamicUpdate? DynamicUpdate = null, bool Aging = false, string? FileName = null, string? AdminMail = null);

public sealed record RecordRequest(string? Name, string? Type, uint Ttl = 3600, RecordData? Data = null, bool UpdatePtr = false);

public sealed record RecordResponse(string Id, string Name, string Fqdn, string Type, uint Ttl, DateTime? Timestamp, RecordData Data, string Etag,
    string? Warning = null)
{
    public static RecordResponse From(DnsRecord r, string zone, string? warning = null) =>
        new(RecordId.Make(r), r.Name, DnsName.Fqdn(r.Name, zone), RecordCodec.TypeName(r.Type), r.Ttl, r.Timestamp,
            RecordCodec.Decode(r.Type, r.Data), RecordId.Etag(r), warning);
}

/// <summary>
/// DNS records have no ID. This one holds the name, the type and a hash of the data, so a record can be found without
/// reading the whole zone. It changes when the data changes, but not when the TTL does.
/// </summary>
public static class RecordId
{
    public static string Make(DnsRecord r) =>
        $"{WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(r.Name.ToLowerInvariant()))}~{r.Type}~{Hash(RecordCodec.Canonical(r))}";

    public static string Etag(DnsRecord r) => $"\"{Hash([.. RecordCodec.Canonical(r), .. BitConverter.GetBytes(r.Ttl)])}\"";

    public static string NameOf(string id)
    {
        try { if (id.Split('~') is [var name, _, _]) return Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(name)); }
        catch (FormatException) { }
        throw new ArgumentException("The record ID is not valid.");
    }

    private static string Hash(byte[] b) => Convert.ToHexStringLower(SHA256.HashData(b))[..24];
}

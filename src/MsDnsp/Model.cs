namespace MsDnsp;

public enum DnsZoneType : byte { Cache = 0, Primary = 1, Secondary = 2, Stub = 3, Forwarder = 4, SecondaryCache = 5 }
public enum DynamicUpdate { None = 0, NonsecureAndSecure = 1, Secure = 2 }

/// <summary>Where a zone is stored. Domain, Forest and Legacy are AD-integrated.</summary>
public enum ZoneStorage { File, Domain, Forest, Legacy, CustomPartition }

public sealed record DnsZone(string Name, DnsZoneType Type, bool IsReverse, bool IsDsIntegrated, bool IsAutoCreated, bool IsPaused,
    bool IsReadOnly, bool AgingEnabled, DynamicUpdate DynamicUpdate, ZoneStorage Storage, string? DirectoryPartition)
{
    /// <summary>Set after a create if a setting could not be applied.</summary>
    public string? Warning { get; init; }
}

public sealed record ZoneCreateOptions(string Name, ZoneStorage Storage, DynamicUpdate DynamicUpdate = DynamicUpdate.None,
    bool Aging = false, string? FileName = null, string? AdminMail = null);

/// <summary>A record as stored. <see cref="Data"/> is the exact MS-DNSP encoding, kept so it can be sent back to match this record.</summary>
public sealed record DnsRecord(string Name, ushort Type, uint Ttl, byte[] Data, uint TimestampHours = 0)
{
    private static readonly DateTime Epoch = new(1601, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    /// <summary>Last refresh of a dynamic record, or null for a static one.</summary>
    public DateTime? Timestamp => TimestampHours == 0 ? null : Epoch.AddHours(TimestampHours);
}

/// <summary>What to do with the PTR record that matches an A or AAAA record.</summary>
public enum PtrHandling
{
    /// <summary>Leave PTR records alone. Needs Windows Server 2016 or later: older servers delete the old PTR on a replace.</summary>
    Keep,
    /// <summary>Let the DNS server create or update the PTR record.</summary>
    Update
}

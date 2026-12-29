namespace MsDnsp;

/// <summary>The DNS service processed the call and returned a Win32 error.</summary>
public sealed class DnsServerException(uint code, string operation)
    : Exception($"{operation}: {Describe(code)} (Win32 {code})")
{
    public uint Code { get; } = code;

    public const uint AccessDenied = 5, InvalidParameter = 87, InvalidName = 123, MoreData = 234,
        NotUnique = 9604, ZoneDoesNotExist = 9601, ZoneAlreadyExists = 9609, RecordDoesNotExist = 9701, RecordFormat = 9702,
        NodeCreationFailed = 9703, UnknownRecordType = 9704, RecordTimedOut = 9705, NameNotInZone = 9706, CnameLoop = 9707,
        NodeIsCname = 9708, CnameCollision = 9709, RecordAlreadyExists = 9711, NameDoesNotExist = 9714, PtrCreateFailed = 9715,
        DsZoneAlreadyExists = 9718;

    public static string Describe(uint code) => code switch
    {
        AccessDenied => "access denied",
        InvalidParameter => "invalid parameter",
        InvalidName => "invalid name",
        ZoneDoesNotExist => "the zone does not exist",
        ZoneAlreadyExists or DsZoneAlreadyExists => "the zone already exists",
        RecordDoesNotExist => "the record does not exist",
        RecordFormat => "invalid record format",
        NameNotInZone => "the name is not in the zone",
        NodeIsCname => "the name already has a CNAME record",
        CnameCollision => "a CNAME cannot share a name with other records",
        RecordAlreadyExists => "the record already exists",
        NameDoesNotExist => "the name does not exist",
        PtrCreateFailed => "the record was saved, but its PTR record was not",
        _ => "the DNS server returned an error"
    };
}

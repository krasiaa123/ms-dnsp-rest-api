namespace MsDnsp.Security;

/// <summary>
/// Client side of a Kerberos context in DCE style (three legs: AP-REQ, AP-REP, AP-REP),
/// used at RPC_C_AUTHN_LEVEL_PKT_PRIVACY.
/// </summary>
public interface IRpcSecurityContext : IDisposable
{
    /// <summary>Consumes the peer's token and returns the next one to send (may be empty).</summary>
    byte[] Step(ReadOnlySpan<byte> input, out bool complete);

    /// <summary>Token size for a fragment with this much stub data.</summary>
    int TokenSize(int dataLength);

    /// <summary>Encrypts <paramref name="data"/> in place. Header and trailer are covered by the signature if signHeader is true.</summary>
    void Seal(byte[] pdu, int dataOffset, int dataLength, int trailerOffset, int tokenLength, bool signHeader);

    /// <summary>Verifies and decrypts a received fragment in place.</summary>
    void Unseal(byte[] pdu, int dataOffset, int dataLength, int trailerOffset, int tokenLength, bool signHeader);
}

public static class RpcSecurity
{
    /// <summary>Kerberos as the identity of the current process: SSPI on Windows, MIT GSSAPI on Linux.</summary>
    public static IRpcSecurityContext CreateKerberos(string service, string host) =>
        OperatingSystem.IsWindows() ? new SspiKerberosContext($"{service}/{host}")
        : OperatingSystem.IsLinux() ? new GssapiKerberosContext($"{service}@{host}")
        : throw new PlatformNotSupportedException("Only Windows and Linux are supported.");
}

public sealed class RpcAuthenticationException(string message) : Exception(message);

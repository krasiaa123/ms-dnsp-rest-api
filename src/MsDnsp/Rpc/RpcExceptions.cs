namespace MsDnsp.Rpc;

/// <summary>The peer sent something that is not valid DCE/RPC.</summary>
public class RpcProtocolException(string message) : IOException(message);

/// <summary>The server refused the call at the RPC level (before the DNS service handled it).</summary>
public sealed class RpcFaultException(uint status)
    : Exception($"RPC fault 0x{status:X8}{Describe(status)}")
{
    public uint Status { get; } = status;
    public bool IsAccessDenied => Status == 5;

    private static string Describe(uint s) => s switch
    {
        5 => " (access denied)",
        0x1C010002 => " (operation number not supported)",
        0x1C010003 => " (unknown interface)",
        0x000006F7 => " (the server could not decode the request)",
        0x00000721 => " (security package error)",
        _ => ""
    };
}

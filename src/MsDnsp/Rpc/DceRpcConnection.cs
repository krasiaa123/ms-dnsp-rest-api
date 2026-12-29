using System.Buffers.Binary;
using System.Net.Sockets;
using MsDnsp.Security;

namespace MsDnsp.Rpc;

/// <summary>
/// One DCE/RPC connection over TCP (ncacn_ip_tcp), bound to one interface.
/// Not thread-safe: one call at a time. After any exception other than <see cref="RpcFaultException"/> it is unusable.
/// </summary>
public sealed class DceRpcConnection : IDisposable
{
    private const byte Request = 0, Response = 2, Fault = 3, Bind = 11, BindAck = 12, BindNak = 13,
        AlterContext = 14, AlterContextResp = 15, Auth3 = 16;
    private const byte First = 1, Last = 2, SupportHeaderSign = 4;
    private const byte AuthnKerberos = 16, PacketPrivacy = 6;
    private const int MaxFragment = 5840, HeaderSize = 24, MaxReply = 64 * 1024 * 1024;
    private static readonly Guid NdrSyntax = new("8a885d04-1ceb-11c9-9fe8-08002b104860");

    private readonly TcpClient _tcp;
    private readonly NetworkStream _stream;
    private readonly IRpcSecurityContext? _security;
    private bool _signHeader;
    private int _maxSend = MaxFragment;
    private uint _callId = 1;

    public DateTime CreatedUtc { get; } = DateTime.UtcNow;
    public DateTime LastUsedUtc { get; private set; } = DateTime.UtcNow;
    public bool Broken { get; private set; }

    private DceRpcConnection(TcpClient tcp, IRpcSecurityContext? security)
    {
        _tcp = tcp;
        _stream = tcp.GetStream();
        _security = security;
    }

    public static async Task<DceRpcConnection> ConnectAsync(string host, int port, Guid iface, ushort major, ushort minor,
        Func<IRpcSecurityContext>? security, CancellationToken ct)
    {
        var tcp = new TcpClient { NoDelay = true };
        IRpcSecurityContext? ctx = null;
        try
        {
            await tcp.ConnectAsync(host, port, ct);
            ctx = security?.Invoke();
            var c = new DceRpcConnection(tcp, ctx);
            await c.BindAsync(iface, major, minor, ct);
            return c;
        }
        catch { ctx?.Dispose(); tcp.Dispose(); throw; }
    }

    /// <summary>True if the peer has closed an idle connection.</summary>
    public bool IsStale()
    {
        try { return Broken || !_tcp.Connected || _tcp.Client.Poll(0, SelectMode.SelectRead); }
        catch (SocketException) { return true; }
    }

    private async Task BindAsync(Guid iface, ushort major, ushort minor, CancellationToken ct)
    {
        var body = new NdrWriter();
        body.U16(MaxFragment); body.U16(MaxFragment); body.U32(0);
        body.U8(1); body.U8(0); body.U16(0);
        body.U16(0); body.U8(1); body.U8(0);
        body.Bytes(iface.ToByteArray()); body.U16(major); body.U16(minor);
        body.Bytes(NdrSyntax.ToByteArray()); body.U32(2);
        var bind = body.ToArray();

        var complete = _security is null;
        var token = _security?.Step(default, out complete) ?? [];
        await SendControlAsync(Bind, bind, token, ct);
        var ack = await ReceiveAsync(ct);
        if (ack[2] == BindNak)
            throw new RpcProtocolException($"The server rejected the RPC bind (reason {(ack.Length >= 18 ? U16(ack, 16) : 0)}).");
        CheckAck(ack, BindAck);
        _signHeader = _security is not null && (ack[3] & SupportHeaderSign) != 0;
        _maxSend = Math.Clamp((int)U16(ack, 18), 1432, MaxFragment);

        while (!complete)
        {
            token = _security!.Step(AuthToken(ack), out complete);
            if (complete)
            {
                // AUTH3 has no reply. A server that refuses it answers the first request with a fault.
                if (token.Length > 0) await SendControlAsync(Auth3, new byte[4], token, ct);
            }
            else
            {
                await SendControlAsync(AlterContext, bind, token, ct);
                ack = await ReceiveAsync(ct);
                CheckAck(ack, AlterContextResp);
            }
        }
    }

    private static void CheckAck(byte[] pdu, byte expected)
    {
        if (pdu[2] == Fault && pdu.Length >= 28) throw new RpcFaultException(U32(pdu, 24));
        if (pdu[2] != expected || pdu.Length < 28) throw new RpcProtocolException($"Unexpected RPC packet type {pdu[2]} during bind.");
        var pos = (26 + U16(pdu, 24) + 3) & ~3;       // secondary address, then aligned result list
        if (pos + 8 > pdu.Length) throw new RpcProtocolException("Truncated bind reply.");
        if (pdu[pos] == 0 || U16(pdu, pos + 4) != 0)
            throw new RpcProtocolException("The server does not offer the DNS management interface on this port.");
    }

    private static ReadOnlySpan<byte> AuthToken(byte[] pdu)
    {
        int len = U16(pdu, 10);
        if (len == 0 || len + 24 > pdu.Length) throw new RpcAuthenticationException("The server sent no authentication token.");
        return pdu.AsSpan(pdu.Length - len);
    }

    private async Task SendControlAsync(byte type, byte[] body, byte[] token, CancellationToken ct)
    {
        var w = new NdrWriter();
        w.Bytes(new byte[16]);
        w.Bytes(body);
        if (token.Length > 0)
        {
            w.Align(4);
            w.Bytes([AuthnKerberos, PacketPrivacy, 0, 0, 0, 0, 0, 0]);
            w.Bytes(token);
        }
        var pdu = w.ToArray();
        if (pdu.Length > ushort.MaxValue) throw new RpcAuthenticationException("The Kerberos ticket is too large for an RPC bind.");
        var flags = (byte)(First | Last | (type == Bind && token.Length > 0 ? SupportHeaderSign : 0));
        Header(pdu, type, flags, token.Length);
        await _stream.WriteAsync(pdu, ct);
    }

    private void Header(byte[] pdu, byte type, byte flags, int authLength)
    {
        pdu[0] = 5; pdu[2] = type; pdu[3] = flags; pdu[4] = 0x10;
        BinaryPrimitives.WriteUInt16LittleEndian(pdu.AsSpan(8), (ushort)pdu.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(pdu.AsSpan(10), (ushort)authLength);
        BinaryPrimitives.WriteUInt32LittleEndian(pdu.AsSpan(12), _callId);
    }

    /// <summary>Calls a method and returns the decrypted reply stub.</summary>
    public async Task<byte[]> CallAsync(ushort opnum, byte[] stub, CancellationToken ct)
    {
        if (Broken) throw new InvalidOperationException("The RPC connection is no longer usable.");
        try
        {
            _callId++;
            await SendRequestAsync(opnum, stub, ct);
            var reply = await ReceiveReplyAsync(ct);
            LastUsedUtc = DateTime.UtcNow;
            return reply;
        }
        catch { Broken = true; throw; }
    }

    private async Task SendRequestAsync(ushort opnum, byte[] stub, CancellationToken ct)
    {
        var tokenLength = _security?.TokenSize(1024) ?? 0;
        var room = (_maxSend - HeaderSize - (_security is null ? 0 : 8 + tokenLength)) & ~15;
        var sent = 0;
        do
        {
            var n = Math.Min(room, stub.Length - sent);
            var pad = _security is null ? 0 : (16 - n % 16) % 16;
            var token = _security?.TokenSize(n + pad) ?? 0;
            var pdu = new byte[HeaderSize + n + pad + (_security is null ? 0 : 8 + token)];
            var flags = (byte)((sent == 0 ? First : 0) | (sent + n == stub.Length ? Last : 0));
            Header(pdu, Request, flags, token);
            BinaryPrimitives.WriteUInt32LittleEndian(pdu.AsSpan(16), (uint)(stub.Length - sent));
            BinaryPrimitives.WriteUInt16LittleEndian(pdu.AsSpan(22), opnum);
            stub.AsSpan(sent, n).CopyTo(pdu.AsSpan(HeaderSize));
            if (_security is not null)
            {
                var trailer = HeaderSize + n + pad;
                pdu[trailer] = AuthnKerberos; pdu[trailer + 1] = PacketPrivacy; pdu[trailer + 2] = (byte)pad;
                _security.Seal(pdu, HeaderSize, n + pad, trailer, token, _signHeader);
            }
            await _stream.WriteAsync(pdu, ct);
            sent += n;
        } while (sent < stub.Length);
    }

    private async Task<byte[]> ReceiveReplyAsync(CancellationToken ct)
    {
        var result = new MemoryStream();
        while (true)
        {
            var pdu = await ReceiveAsync(ct);
            if (pdu[2] == Fault && pdu.Length >= 28) throw new RpcFaultException(U32(pdu, 24));
            if (pdu[2] != Response || pdu.Length < HeaderSize || U32(pdu, 12) != _callId)
                throw new RpcProtocolException($"Unexpected RPC packet type {pdu[2]}.");

            var length = pdu.Length - HeaderSize;
            if (_security is not null)
            {
                int token = U16(pdu, 10);
                var trailer = pdu.Length - token - 8;
                if (token == 0 || trailer < HeaderSize || pdu[trailer] != AuthnKerberos || pdu[trailer + 1] != PacketPrivacy)
                    throw new RpcProtocolException("The server's reply is not protected as agreed.");
                length = trailer - HeaderSize;
                _security.Unseal(pdu, HeaderSize, length, trailer, token, _signHeader);
                length -= pdu[trailer + 2];
                if (length < 0) throw new RpcProtocolException("Invalid padding in the server's reply.");
            }
            result.Write(pdu, HeaderSize, length);
            if (result.Length > MaxReply) throw new RpcProtocolException("The server's reply is too large.");
            if ((pdu[3] & Last) != 0) return result.ToArray();
        }
    }

    private async Task<byte[]> ReceiveAsync(CancellationToken ct)
    {
        var header = new byte[16];
        await _stream.ReadExactlyAsync(header, ct);
        int length = U16(header, 8);
        if (header[0] != 5 || header[4] != 0x10 || length < 16) throw new RpcProtocolException("The peer does not speak DCE/RPC 5.0.");
        var pdu = new byte[length];
        header.CopyTo(pdu, 0);
        await _stream.ReadExactlyAsync(pdu.AsMemory(16), ct);
        return pdu;
    }

    private static ushort U16(byte[] b, int o) => BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(o));
    private static uint U32(byte[] b, int o) => BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(o));

    public void Dispose() { Broken = true; _security?.Dispose(); _tcp.Dispose(); }
}

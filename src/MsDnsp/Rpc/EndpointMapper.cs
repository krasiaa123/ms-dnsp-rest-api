using System.Buffers.Binary;

namespace MsDnsp.Rpc;

/// <summary>Asks the endpoint mapper (TCP 135) which dynamic port an interface listens on.</summary>
public static class EndpointMapper
{
    private static readonly Guid Epm = new("e1af8308-5d1f-11c9-91a4-08002b14a0fa");
    private static readonly Guid Ndr = new("8a885d04-1ceb-11c9-9fe8-08002b104860");

    public static async Task<int> ResolveAsync(string host, Guid iface, ushort major, ushort minor, CancellationToken ct)
    {
        using var c = await DceRpcConnection.ConnectAsync(host, 135, Epm, 3, 0, null, ct);
        var tower = Tower(iface, major, minor);
        var w = new NdrWriter();
        w.Pointer(true); w.Bytes(new byte[16]);
        w.Pointer(true); w.U32((uint)tower.Length); w.U32((uint)tower.Length); w.Bytes(tower);
        w.Align(4); w.Bytes(new byte[20]);
        w.U32(4);
        return Parse(await c.CallAsync(3, w.ToArray(), ct))
            ?? throw new RpcProtocolException($"{host} has no RPC endpoint for the DNS service. Is it a Microsoft DNS server with RPC over TCP enabled?");
    }

    internal static byte[] Tower(Guid iface, ushort major, ushort minor)
    {
        var s = new MemoryStream();
        void Le(ushort v) { s.WriteByte((byte)v); s.WriteByte((byte)(v >> 8)); }
        void Uuid(Guid g, ushort maj, ushort min) { Le(19); s.WriteByte(0x0d); s.Write(g.ToByteArray()); Le(maj); Le(2); Le(min); }
        Le(5);
        Uuid(iface, major, minor);
        Uuid(Ndr, 2, 0);
        Le(1); s.WriteByte(0x0b); Le(2); Le(0);                 // connection-oriented RPC
        Le(1); s.WriteByte(0x07); Le(2); Le(0);                 // TCP port, big-endian
        Le(1); s.WriteByte(0x09); Le(4); s.Write(new byte[4]);  // IP address
        return s.ToArray();
    }

    private static int? Parse(byte[] stub)
    {
        var r = new NdrReader(stub);
        r.Bytes(20);
        r.U32(); r.U32(); r.U32();
        var n = r.Count(4);
        var present = 0;
        for (var i = 0; i < n; i++) if (r.U32() != 0) present++;
        for (var i = 0; i < present; i++)
        {
            r.U32();
            var t = r.Bytes(r.Count()).ToArray();
            if (Port(t) is { } port) return port;
        }
        return null;
    }

    private static int? Port(byte[] tower)
    {
        var r = new NdrReader(tower);
        // Tower fields are unaligned, so read them bytewise.
        int Le() => r.U8() | r.U8() << 8;
        var floors = Le();
        for (var i = 0; i < floors; i++)
        {
            var lhs = r.Bytes(Le()).ToArray();
            var rhs = r.Bytes(Le()).ToArray();
            if (lhs is [0x07] && rhs.Length == 2 && BinaryPrimitives.ReadUInt16BigEndian(rhs) is > 0 and var p) return p;
        }
        return null;
    }
}

using System.Buffers.Binary;
using System.Text;

namespace MsDnsp.Rpc;

/// <summary>Little-endian NDR (transfer syntax 2.0) writer. Alignment is relative to the start of the stub.</summary>
public sealed class NdrWriter
{
    private readonly MemoryStream _s = new();
    private uint _referent = 0x00020000;

    public int Length => (int)_s.Length;
    public byte[] ToArray() => _s.ToArray();

    public void Align(int n) { while (_s.Length % n != 0) _s.WriteByte(0); }
    public void U8(byte v) => _s.WriteByte(v);
    public void Bytes(ReadOnlySpan<byte> v) => _s.Write(v);

    public void U16(ushort v)
    {
        Align(2);
        Span<byte> b = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(b, v);
        _s.Write(b);
    }

    public void U32(uint v)
    {
        Align(4);
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(b, v);
        _s.Write(b);
    }

    /// <summary>Writes a unique-pointer referent. Returns false (and writes 0) for null.</summary>
    public bool Pointer(bool present)
    {
        if (!present) { U32(0); return false; }
        U32(_referent += 4);
        return true;
    }

    public void StringA(string v)
    {
        var b = Encoding.UTF8.GetBytes(v + "\0");
        U32((uint)b.Length); U32(0); U32((uint)b.Length);
        Bytes(b);
    }

    public void StringW(string v)
    {
        v += "\0";
        U32((uint)v.Length); U32(0); U32((uint)v.Length);
        Bytes(Encoding.Unicode.GetBytes(v));
    }

    public void UniqueStringA(string? v) { if (Pointer(v is not null)) StringA(v!); }
    public void UniqueStringW(string? v) { if (Pointer(v is not null)) StringW(v!); }
}

/// <summary>Little-endian NDR reader. Every read is bounds-checked, because the data comes from the network.</summary>
public sealed class NdrReader(ReadOnlyMemory<byte> data)
{
    private int _pos;
    public int Remaining => Math.Max(0, data.Length - _pos);

    public void Align(int n) => _pos = (_pos + n - 1) / n * n;

    public ReadOnlySpan<byte> Bytes(int n)
    {
        if (n < 0 || _pos > data.Length || n > data.Length - _pos)
            throw new RpcProtocolException("Truncated or malformed NDR data in the server's reply.");
        var r = data.Span.Slice(_pos, n);
        _pos += n;
        return r;
    }

    public byte U8() => Bytes(1)[0];
    public ushort U16() { Align(2); return BinaryPrimitives.ReadUInt16LittleEndian(Bytes(2)); }
    public uint U32() { Align(4); return BinaryPrimitives.ReadUInt32LittleEndian(Bytes(4)); }

    /// <summary>Reads an element count and rejects values that cannot fit in the remaining data.</summary>
    public int Count(int minElementSize = 1)
    {
        var n = U32();
        if (n > (uint)(Remaining / minElementSize))
            throw new RpcProtocolException("Array length in the server's reply is larger than the reply itself.");
        return (int)n;
    }

    public string StringA()
    {
        U32(); U32();
        return Encoding.UTF8.GetString(Bytes(Count())).TrimEnd('\0');
    }

    public string StringW()
    {
        U32(); U32();
        return Encoding.Unicode.GetString(Bytes(Count(2) * 2)).TrimEnd('\0');
    }
}

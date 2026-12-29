using System.Runtime.InteropServices;
using System.Text;

namespace MsDnsp.Security;

/// <summary>
/// Kerberos through MIT GSSAPI. Uses the default credential cache, or a keytab named by KRB5_CLIENT_KTNAME.
/// </summary>
internal sealed unsafe class GssapiKerberosContext : IRpcSecurityContext
{
    private const string Lib = "libgssapi_krb5.so.2";
    private const uint ReqFlags = 2 /*MUTUAL*/ | 4 /*REPLAY*/ | 8 /*SEQUENCE*/ | 16 /*CONF*/ | 32 /*INTEG*/ | 0x1000 /*DCE_STYLE*/;
    private const uint MustHave = 2 | 16 | 32;
    private const uint IovData = 1, IovHeader = 2, IovSignOnly = 11;

    // Unmanaged for the life of the process: GSSAPI keeps pointers to these.
    private static readonly OidDesc* Krb5 = Oid(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02);
    private static readonly OidDesc* HostBased = Oid(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x01, 0x04);

    private readonly string _service;
    private nint _ctx, _name;

    public GssapiKerberosContext(string service)
    {
        _service = service;
        var bytes = Encoding.UTF8.GetBytes(service);
        fixed (byte* p = bytes)
        fixed (nint* name = &_name)
        {
            var buf = new GssBuffer { Length = (nuint)bytes.Length, Value = p };
            uint minor;
            Check(gss_import_name(&minor, &buf, HostBased, name), minor, "gss_import_name");
        }
    }

    public byte[] Step(ReadOnlySpan<byte> input, out bool complete)
    {
        uint minor, major, flags;
        var output = new GssBuffer();
        fixed (byte* pin = input)
        fixed (nint* ctx = &_ctx)
        {
            var inBuf = new GssBuffer { Length = (nuint)input.Length, Value = pin };
            major = gss_init_sec_context(&minor, 0, ctx, _name, Krb5, ReqFlags, 0, 0, input.IsEmpty ? null : &inBuf,
                null, &output, &flags, null);
        }
        try
        {
            Check(major, minor, $"Kerberos authentication to {_service}");
            complete = (major & 1) == 0;   // GSS_S_CONTINUE_NEEDED
            if (complete && (flags & MustHave) != MustHave)
                throw new RpcAuthenticationException("The Kerberos context lacks mutual authentication or encryption.");
            return new ReadOnlySpan<byte>(output.Value, (int)output.Length).ToArray();
        }
        finally { uint m; gss_release_buffer(&m, &output); }
    }

    public int TokenSize(int dataLength)
    {
        var iov = stackalloc GssIov[2];
        iov[0] = new GssIov { Type = IovHeader };
        iov[1] = new GssIov { Type = IovData, Buffer = new GssBuffer { Length = (nuint)dataLength } };
        uint minor;
        int conf;
        Check(gss_wrap_iov_length(&minor, _ctx, 1, 0, &conf, iov, 2), minor, "gss_wrap_iov_length");
        return (int)iov[0].Buffer.Length;
    }

    public void Seal(byte[] pdu, int dataOffset, int dataLength, int trailerOffset, int tokenLength, bool signHeader)
    {
        fixed (byte* p = pdu)
        {
            var iov = stackalloc GssIov[4];
            var n = Fill(iov, p, dataOffset, dataLength, trailerOffset, tokenLength, signHeader);
            uint minor;
            int conf;
            Check(gss_wrap_iov(&minor, _ctx, 1, 0, &conf, iov, n), minor, "gss_wrap_iov");
            if (conf == 0) throw new RpcAuthenticationException("Kerberos did not encrypt the message.");
        }
    }

    public void Unseal(byte[] pdu, int dataOffset, int dataLength, int trailerOffset, int tokenLength, bool signHeader)
    {
        fixed (byte* p = pdu)
        {
            var iov = stackalloc GssIov[4];
            var n = Fill(iov, p, dataOffset, dataLength, trailerOffset, tokenLength, signHeader);
            uint minor, qop;
            int conf;
            Check(gss_unwrap_iov(&minor, _ctx, &conf, &qop, iov, n), minor, "gss_unwrap_iov");
            if (conf == 0) throw new RpcAuthenticationException("The server's reply was not encrypted.");
        }
    }

    private static int Fill(GssIov* iov, byte* p, int dataOffset, int dataLength, int trailerOffset, int tokenLength, bool signHeader)
    {
        var n = 0;
        iov[n++] = Iov(IovHeader, p + trailerOffset + 8, tokenLength);
        if (signHeader) iov[n++] = Iov(IovSignOnly, p, dataOffset);
        iov[n++] = Iov(IovData, p + dataOffset, dataLength);
        if (signHeader) iov[n++] = Iov(IovSignOnly, p + trailerOffset, 8);
        return n;
    }

    private static GssIov Iov(uint type, byte* p, int length) =>
        new() { Type = type, Buffer = new GssBuffer { Length = (nuint)length, Value = p } };

    private static OidDesc* Oid(params byte[] der)
    {
        var elements = (byte*)NativeMemory.Alloc((nuint)der.Length);
        der.CopyTo(new Span<byte>(elements, der.Length));
        var oid = (OidDesc*)NativeMemory.Alloc((nuint)sizeof(OidDesc));
        *oid = new OidDesc { Length = (uint)der.Length, Elements = elements };
        return oid;
    }

    private static void Check(uint major, uint minor, string what)
    {
        if ((major & 0xFFFF0000) == 0) return;
        throw new RpcAuthenticationException($"{what} failed: {Status(major, 1)}; {Status(minor, 2)}");
    }

    private static string Status(uint code, int type)
    {
        uint minor, more = 0;
        var text = new GssBuffer();
        if ((gss_display_status(&minor, code, type, Krb5, &more, &text) & 0xFFFF0000) != 0) return $"0x{code:X8}";
        var s = Encoding.UTF8.GetString(text.Value, (int)text.Length);
        gss_release_buffer(&minor, &text);
        return s;
    }

    public void Dispose()
    {
        uint minor;
        fixed (nint* ctx = &_ctx) if (_ctx != 0) gss_delete_sec_context(&minor, ctx, null);
        fixed (nint* name = &_name) if (_name != 0) gss_release_name(&minor, name);
        _ctx = _name = 0;
        GC.SuppressFinalize(this);
    }

    ~GssapiKerberosContext() => Dispose();

    [StructLayout(LayoutKind.Sequential)] private struct GssBuffer { public nuint Length; public byte* Value; }
    [StructLayout(LayoutKind.Sequential)] private struct GssIov { public uint Type; public GssBuffer Buffer; }
    [StructLayout(LayoutKind.Sequential)] private struct OidDesc { public uint Length; public byte* Elements; }

    [DllImport(Lib)] private static extern uint gss_import_name(uint* minor, GssBuffer* input, OidDesc* type, nint* output);
    [DllImport(Lib)]
    private static extern uint gss_init_sec_context(uint* minor, nint cred, nint* ctx, nint target, OidDesc* mech, uint req, uint time,
        nint bindings, GssBuffer* input, OidDesc** actualMech, GssBuffer* output, uint* flags, uint* timeRec);
    [DllImport(Lib)] private static extern uint gss_wrap_iov_length(uint* minor, nint ctx, int conf, uint qop, int* confState, GssIov* iov, int count);
    [DllImport(Lib)] private static extern uint gss_wrap_iov(uint* minor, nint ctx, int conf, uint qop, int* confState, GssIov* iov, int count);
    [DllImport(Lib)] private static extern uint gss_unwrap_iov(uint* minor, nint ctx, int* confState, uint* qop, GssIov* iov, int count);
    [DllImport(Lib)] private static extern uint gss_display_status(uint* minor, uint code, int type, OidDesc* mech, uint* more, GssBuffer* text);
    [DllImport(Lib)] private static extern uint gss_release_buffer(uint* minor, GssBuffer* buffer);
    [DllImport(Lib)] private static extern uint gss_release_name(uint* minor, nint* name);
    [DllImport(Lib)] private static extern uint gss_delete_sec_context(uint* minor, nint* ctx, GssBuffer* output);
}

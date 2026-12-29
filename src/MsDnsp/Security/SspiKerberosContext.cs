using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace MsDnsp.Security;

/// <summary>Kerberos through Windows SSPI. Uses the process identity (for example a gMSA).</summary>
[SupportedOSPlatform("windows")]
internal sealed unsafe class SspiKerberosContext : IRpcSecurityContext
{
    private const uint ReqFlags = 0x2 /*MUTUAL_AUTH*/ | 0x4 /*REPLAY_DETECT*/ | 0x8 /*SEQUENCE_DETECT*/
        | 0x10 /*CONFIDENTIALITY*/ | 0x200 /*USE_DCE_STYLE*/ | 0x800 /*CONNECTION*/ | 0x10000 /*INTEGRITY*/;
    private const uint MustHave = 0x2 | 0x10 | 0x10000;
    private const uint BufData = 1, BufToken = 2, ReadOnlyWithChecksum = 0x10000000;
    private const int ContinueNeeded = 0x00090312;

    private readonly string _spn;
    private SecHandle _cred, _ctx;
    private bool _hasCred, _hasCtx;
    private int _trailer;

    public SspiKerberosContext(string spn)
    {
        _spn = spn;
        long expiry;
        fixed (SecHandle* cred = &_cred)
            Check(AcquireCredentialsHandleW(null, "Kerberos", 2 /*OUTBOUND*/, 0, 0, 0, 0, cred, &expiry), "AcquireCredentialsHandle");
        _hasCred = true;
    }

    public byte[] Step(ReadOnlySpan<byte> input, out bool complete)
    {
        var output = new byte[65536];
        uint attrs;
        long expiry;
        int rc, length;
        fixed (byte* pin = input)
        fixed (byte* pout = output)
        fixed (SecHandle* cred = &_cred)
        fixed (SecHandle* ctx = &_ctx)
        {
            var inBuf = new SecBuffer { Count = (uint)input.Length, Type = BufToken, Data = pin };
            var inDesc = new SecBufferDesc { Count = 1, Buffers = &inBuf };
            var outBuf = new SecBuffer { Count = (uint)output.Length, Type = BufToken, Data = pout };
            var outDesc = new SecBufferDesc { Count = 1, Buffers = &outBuf };
            rc = InitializeSecurityContextW(cred, _hasCtx ? ctx : null, _spn, ReqFlags, 0, 0x10 /*NATIVE_DREP*/,
                input.IsEmpty ? null : &inDesc, 0, ctx, &outDesc, &attrs, &expiry);
            length = (int)outBuf.Count;
        }
        if (rc < 0) Check(rc, $"Kerberos authentication to {_spn}");
        _hasCtx = true;
        complete = rc != ContinueNeeded;
        if (complete)
        {
            if ((attrs & MustHave) != MustHave)
                throw new RpcAuthenticationException("The Kerberos context lacks mutual authentication or encryption.");
            SecPkgSizes sizes;
            fixed (SecHandle* ctx = &_ctx) Check(QueryContextAttributesW(ctx, 0, &sizes), "QueryContextAttributes");
            _trailer = (int)sizes.SecurityTrailer;
        }
        return output[..length];
    }

    public int TokenSize(int dataLength) => _trailer;

    public void Seal(byte[] pdu, int dataOffset, int dataLength, int trailerOffset, int tokenLength, bool signHeader) =>
        Process(true, pdu, dataOffset, dataLength, trailerOffset, tokenLength, signHeader);

    public void Unseal(byte[] pdu, int dataOffset, int dataLength, int trailerOffset, int tokenLength, bool signHeader) =>
        Process(false, pdu, dataOffset, dataLength, trailerOffset, tokenLength, signHeader);

    private void Process(bool encrypt, byte[] pdu, int dataOffset, int dataLength, int trailerOffset, int tokenLength, bool signHeader)
    {
        fixed (byte* p = pdu)
        fixed (SecHandle* ctx = &_ctx)
        {
            var b = stackalloc SecBuffer[4];
            uint n = 0;
            if (signHeader) b[n++] = new SecBuffer { Count = (uint)dataOffset, Type = BufData | ReadOnlyWithChecksum, Data = p };
            b[n++] = new SecBuffer { Count = (uint)dataLength, Type = BufData, Data = p + dataOffset };
            if (signHeader) b[n++] = new SecBuffer { Count = 8, Type = BufData | ReadOnlyWithChecksum, Data = p + trailerOffset };
            b[n++] = new SecBuffer { Count = (uint)tokenLength, Type = BufToken, Data = p + trailerOffset + 8 };
            var desc = new SecBufferDesc { Count = n, Buffers = b };
            uint qop;
            Check(encrypt ? EncryptMessage(ctx, 0, &desc, 0) : DecryptMessage(ctx, &desc, 0, &qop),
                encrypt ? "EncryptMessage" : "DecryptMessage");
        }
    }

    private static void Check(int rc, string what)
    {
        if (rc < 0)
            throw new RpcAuthenticationException($"{what} failed: 0x{rc:X8} {Marshal.GetPInvokeErrorMessage(rc)}");
    }

    public void Dispose()
    {
        fixed (SecHandle* ctx = &_ctx) if (_hasCtx) DeleteSecurityContext(ctx);
        fixed (SecHandle* cred = &_cred) if (_hasCred) FreeCredentialsHandle(cred);
        _hasCtx = _hasCred = false;
        GC.SuppressFinalize(this);
    }

    ~SspiKerberosContext() => Dispose();

    [StructLayout(LayoutKind.Sequential)] private struct SecHandle { public nint Lower, Upper; }
    [StructLayout(LayoutKind.Sequential)] private struct SecBuffer { public uint Count; public uint Type; public byte* Data; }
    [StructLayout(LayoutKind.Sequential)] private struct SecBufferDesc { public uint Version; public uint Count; public SecBuffer* Buffers; }
    [StructLayout(LayoutKind.Sequential)] private struct SecPkgSizes { public uint MaxToken, MaxSignature, BlockSize, SecurityTrailer; }

    [DllImport("secur32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int AcquireCredentialsHandleW(string? principal, string package, uint use, nint logonId, nint authData,
        nint getKeyFn, nint getKeyArg, SecHandle* credential, long* expiry);
    [DllImport("secur32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int InitializeSecurityContextW(SecHandle* credential, SecHandle* context, string target, uint req, uint reserved1,
        uint drep, SecBufferDesc* input, uint reserved2, SecHandle* newContext, SecBufferDesc* output, uint* attrs, long* expiry);
    [DllImport("secur32.dll", ExactSpelling = true)]
    private static extern int QueryContextAttributesW(SecHandle* context, uint attribute, void* buffer);
    [DllImport("secur32.dll", ExactSpelling = true)]
    private static extern int EncryptMessage(SecHandle* context, uint qop, SecBufferDesc* message, uint sequence);
    [DllImport("secur32.dll", ExactSpelling = true)]
    private static extern int DecryptMessage(SecHandle* context, SecBufferDesc* message, uint sequence, uint* qop);
    [DllImport("secur32.dll", ExactSpelling = true)] private static extern int DeleteSecurityContext(SecHandle* context);
    [DllImport("secur32.dll", ExactSpelling = true)] private static extern int FreeCredentialsHandle(SecHandle* credential);
}

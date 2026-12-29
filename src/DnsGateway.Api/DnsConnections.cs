using System.Collections.Concurrent;
using System.Net.Sockets;
using MsDnsp;
using MsDnsp.Rpc;
using MsDnsp.Security;

namespace DnsGateway.Api;

/// <summary>The DNS server could not be reached or the connection failed.</summary>
public sealed class DnsUnavailableException(string message, bool outcomeUnknown, Exception inner) : Exception(message, inner)
{
    /// <summary>True if a change may have been applied before the connection failed.</summary>
    public bool OutcomeUnknown { get; } = outcomeUnknown;
}

/// <summary>Pools authenticated connections per server, because each new one costs a Kerberos exchange.</summary>
public sealed class DnsConnections(GatewayOptions options, ILogger<DnsConnections> log) : IDisposable
{
    private static readonly TimeSpan MaxIdle = TimeSpan.FromMinutes(2), MaxAge = TimeSpan.FromMinutes(30);
    private readonly ConcurrentDictionary<string, Pool> _pools = new(StringComparer.OrdinalIgnoreCase);

    private sealed class Pool(int size)
    {
        public readonly SemaphoreSlim Slots = new(size);
        public readonly ConcurrentStack<DnsServerClient> Idle = new();
    }

    /// <summary>Runs a read. Retried once if a pooled connection turns out to be dead.</summary>
    public Task<T> ReadAsync<T>(string server, Func<DnsServerClient, CancellationToken, Task<T>> call, CancellationToken ct) => RunAsync(server, call, false, ct);

    /// <summary>Runs a change. Never retried, and not cancelled when the caller disconnects, so the outcome stays known.</summary>
    public Task<T> WriteAsync<T>(string server, Func<DnsServerClient, CancellationToken, Task<T>> call) => RunAsync(server, call, true, default);

    private async Task<T> RunAsync<T>(string server, Func<DnsServerClient, CancellationToken, Task<T>> call, bool write, CancellationToken ct)
    {
        var pool = _pools.GetOrAdd(server, _ => new Pool(options.MaxConnectionsPerServer));
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(options.CallTimeoutSeconds));
        try { await pool.Slots.WaitAsync(timeout.Token); }
        catch (OperationCanceledException e) when (!ct.IsCancellationRequested)
        {
            throw new DnsUnavailableException($"All connections to '{server}' are busy.", false, e);
        }
        try
        {
            for (var attempt = 0; ; attempt++)
            {
                DnsServerClient? client = null;
                var pooled = false;
                try
                {
                    client = TakeIdle(pool);
                    pooled = client is not null;
                    client ??= await ConnectAsync(server, timeout.Token);
                    return await call(client, timeout.Token);
                }
                catch (Exception e) when (e is IOException or SocketException or RpcAuthenticationException
                    || e is OperationCanceledException && !ct.IsCancellationRequested)
                {
                    if (pooled && !write && attempt == 0 && e is not OperationCanceledException) continue;
                    var sent = client is not null;
                    log.LogWarning(e, "Call to DNS server {Server} failed", server);
                    throw new DnsUnavailableException(
                        e is OperationCanceledException ? $"DNS server '{server}' did not answer in time."
                        : e is RpcAuthenticationException ? $"Kerberos sign-in to DNS server '{server}' failed. See the gateway log."
                        : $"The connection to DNS server '{server}' failed.", write && sent, e);
                }
                finally
                {
                    if (client is { Broken: false }) pool.Idle.Push(client); else client?.Dispose();
                }
            }
        }
        finally { pool.Slots.Release(); }
    }

    private static DnsServerClient? TakeIdle(Pool pool)
    {
        while (pool.Idle.TryPop(out var c))
        {
            var now = DateTime.UtcNow;
            if (now - c.LastUsedUtc < MaxIdle && now - c.CreatedUtc < MaxAge && !c.IsStale()) return c;
            c.Dispose();
        }
        return null;
    }

    private Task<DnsServerClient> ConnectAsync(string server, CancellationToken ct)
    {
        var s = options.Servers[server];
        return DnsServerClient.ConnectAsync(new() { Host = s.Host, Port = s.Port, ServiceClass = s.ServiceClass }, ct);
    }

    public void Dispose()
    {
        foreach (var p in _pools.Values) while (p.Idle.TryPop(out var c)) c.Dispose();
    }
}

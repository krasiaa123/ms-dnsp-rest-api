# CLAUDE.md

REST API for Microsoft DNS Server that speaks MS-DNSP (DCE/RPC over TCP) directly. C#, .NET 10. Read `docs/architecture.md` before
changing protocol code.

## Commands

```
dotnet build
dotnet run --project tests/MsDnsp.Tests                                   # offline tests, always safe
dotnet run --project tests/MsDnsp.Tests -- <dns-server-fqdn>              # live tests: creates and deletes zone gwtest<pid>.local
python tests/api-smoke.py <url> <server> <admin-key> <reader-key>         # end to end, needs a running API
powershell -ExecutionPolicy Bypass -File run-dev.ps1 -DnsServer <fqdn>    # local API with Swagger UI
```

**Live tests and the API change real DNS.** Run them only against a server the user has named as a lab server in this conversation.

## Layout

- `src/MsDnsp`: protocol library, no ASP.NET. `Rpc/` is DCE/RPC and NDR, `Security/` is Kerberos, `DnsServerClient.cs` holds the DNS calls,
  `RecordData.cs` the record formats, `DnsName.cs` the name checks.
- `src/DnsGateway.Api`: `Endpoints.cs` (all routes), `Security.cs` (API keys, access rules), `DnsConnections.cs` (pool), `AuditLog.cs`,
  `Hosting.cs` (service, IIS or console). `openapi.yaml` is written by hand.
- `deploy/`: install scripts. `tests/`: plain console tests, no test framework.

## Rules

- **Never weaken `DnsName` checks.** Names such as `..AllZones` make the server act on every zone, and access rules are per zone.
- **Do not trust the server to refuse stale changes.** Windows reports success when the record to replace or delete is gone.
  `DnsServerClient` checks first, and `Endpoints.LockName` lets one change at a time through per name. Keep both.
- **Never retry a change automatically.** Reads may be retried once. A broken connection during a change is "outcome unknown" (504).
- **Every change goes through `Endpoints.Change`,** which writes the audit log before and after.
- **Every route calls `Require` or `RequireServer` first.** Access is denied unless a rule allows it.
- Bounds-check everything read from the network: use `NdrReader`, not raw offsets.
- A new or changed route or field also goes into `openapi.yaml`, `docs/usage.md` and `tests/api-smoke.py`. A new setting goes into
  `GatewayOptions`, `appsettings.json` and `docs/configuration.md`.
- Warnings are errors. No new NuGet packages without asking: the only two are for Windows Service hosting, behind `WINDOWS_SERVICE`.
- Code under `#if WINDOWS_SERVICE` compiles only on Windows. CI covers it.
- `.ps1` files must work in Windows PowerShell 5.1: ASCII only, no `??`, `?.`, `&&` or ternary.
- Protocol code comes from Microsoft's specifications. Never copy from Samba or other GPL code.
- No real server names, domains, keys or audit logs in code, docs or commits.

## Windows and Samba differ

Passing against Samba does not prove it works on Windows. Known differences:

| Case | Windows | Samba |
|---|---|---|
| Replace or delete a record that is gone | Success | Error |
| Dynamic update setting in the zone create call | Ignored, so it is set in a second call | Applied |
| Aging flag in the zone info | Reported | Not reported |
| PTR flags | Used | Ignored |
| Zone names ending in `.example` | Refused by one tested server (Win32 123) | Accepted |

# MS-DNSP Gateway

REST API for Microsoft DNS Server that speaks the native management protocol,
[MS-DNSP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dnsp/4181e2e1-dd62-45ba-8ed2-e7129585302c),
the same protocol as `dnsmgmt.msc`. No WinRM, WMI or PowerShell. .NET 10, no native DLL, and
no NuGet packages except two from Microsoft for running as a Windows Service.

```
Client --HTTPS/JSON--> DnsGateway.Api --MS-DNSP over RPC/TCP, Kerberos, encrypted--> DNS server
                       sign-in, access rules, audit
```

**Documentation:** [Using the API](docs/usage.md) | [Configuration](docs/configuration.md) | [How it works](docs/architecture.md) |
[CLAUDE.md](CLAUDE.md) for working on the code with Claude Code

| Project | Contents |
|---|---|
| `src/MsDnsp` | Protocol library: DCE/RPC, NDR, Kerberos (SSPI on Windows, MIT GSSAPI on Linux), DNS operations |
| `src/DnsGateway.Api` | REST API. The contract is in `openapi.yaml`, also served at `/openapi.yaml` |
| `tests/MsDnsp.Tests` | Protocol tests, offline and live |
| `tests/api-smoke.py` | End-to-end API test |

> **Early version.** The protocol library passes its tests against Windows DNS Server, but the installers and other parts below have
> not been tested on Windows yet. See [Test status](#test-status). Use it in a lab first: it makes real changes to DNS.

## Try it

As a domain user who may manage DNS on a lab server:

```powershell
powershell -ExecutionPolicy Bypass -File .\run-dev.ps1 -DnsServer dc1.lab.example
```

This starts the API on your PC with a new key and opens Swagger UI. Press **Authorize**, paste the key, and make calls.
The key can read all zones, but can change only `gwapi.local` (see `-ChangeZone`).

For a permanent setup, make a key with `dotnet run --project src/DnsGateway.Api -- new-key`, and put its hash, your servers and
the access rules in `appsettings.json`. See `appsettings.Example.json`.

Swagger UI is at `/swagger`, built in, with nothing loaded from the internet. To turn it off, set `Gateway:Swagger` to `false`.

## Test status

| | Windows DNS Server | Samba 4.19 AD DC |
|---|---|---|
| Protocol library, 28 tests | Passed from Windows, 29 December 2026 | Passed from Linux |
| REST API and Swagger UI | Not yet | Passed from Linux |

**Not tested yet:** the Windows Service and IIS installs, Windows sign-in to the API, automatic PTR updates (`updatePtr`), paging of very large zones
(`ERROR_MORE_DATA`), and file-backed zones.

One Windows server refused every zone name ending in `.example` with Win32 123, also from `dnscmd`, so the tests use `.local` names.

Run the protocol tests on a **lab** server. They create and delete an AD-integrated zone named `gwtest<pid>.local`:

```powershell
dotnet run --project tests/MsDnsp.Tests -- dc1.lab.example
```

## Install on Windows: service or IIS

Both use the same build, settings and access rules. Install one of them per server, not both.

| | Windows Service | IIS |
|---|---|---|
| Needs on the server | ASP.NET Core 10 Runtime | IIS, Windows Authentication, .NET 10 Hosting Bundle |
| HTTPS certificate | From `LocalMachine\My`, by subject. A renewed one is used after a restart, but the account needs Read on its private key: run the installer again | IIS binding: run the installer again after a renewal |
| Choose it when | The server has no IIS | You already run and monitor IIS |

**1. Build**, on a PC with the .NET 10 SDK and access to nuget.org or your own NuGet feed:

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\publish.ps1
```

Without NuGet, add `-NoNuGet`. That build works in IIS, but not as a service.

**2. Copy** the `publish` folder to the server.

**3. Install**, in Windows PowerShell as administrator. Without a certificate, it only answers on the server itself:

```powershell
.\install-service.ps1 -DnsServer dc1.corp.example      # or .\install-iis.ps1
```

For real use:

```powershell
.\install-service.ps1 -DnsServer dc1.corp.example -Account 'CORP\gmsa-dns$' `
    -CertificateSubject dnsapi.corp.example -AdminGroup 'CORP\DNS-Gateway-Admins'
```

The first install prints a read-only API key. Moving from the local install to HTTPS needs `uninstall.ps1 -RemoveData` first.

- **Settings:** `C:\ProgramData\MsDnsGateway\appsettings.json`. Restart the service or application pool after a change.
- **Audit log:** `C:\ProgramData\MsDnsGateway\logs\audit.jsonl`. It is not rotated.
- **Upgrade:** run the installer again with the same parameters. Settings and logs are kept.
- **Remove:** `uninstall.ps1`. Add `-RemoveData` to delete the settings and the audit log too.

**Account.** With the default, `NetworkService`, the DNS server sees the computer account (`CORP\SERVER$`). For a gMSA, first run
`Install-ADServiceAccount` on the server. Give the account DNS rights only on the zones it manages, and avoid `DnsAdmins` where you can.
With a gMSA, Kerberos sign-in also needs `setspn -S HTTP/dnsapi.corp.example CORP\gmsa-dns$`.

**Firewall**, gateway to DNS server: TCP 135 plus the RPC dynamic range. With `Port` set for the server, 135 is not needed.

On Linux or Kubernetes, use a keytab: set `KRB5_CLIENT_KTNAME`, `KRB5CCNAME` and `KRB5_CONFIG`, and install
`libgssapi-krb5-2`. Only API keys work there. Set `rdns = false` in `krb5.conf`.

## Behaviour to know about

- **Access:** nothing is allowed without a rule in `Access`. Levels: `Read`, `Write` (records), `ZoneAdmin` (zones too).
  `*.corp.example` does not match `corp.example` itself.
- **Your account and the gateway's:** the DNS server only sees the gateway's account. `403` means the caller lacks a rule.
  `502` with "gateway's own account" means the service account lacks rights.
- **Stale changes are refused:** PUT and DELETE check that the record still has the data you read, and fail if not. Send
  `If-Match` to catch TTL changes too. Windows itself accepts stale changes, so the gateway does this check, one change at a
  time per name. The protocol has no locks: another tool, or a second gateway instance, can still change the record in the
  moment between check and update. Run one instance if that matters.
- **`504 outcome unknown`:** the connection broke during a change. Read before you retry. Changes are never retried automatically.
- **CNAME:** the protocol silently replaces an existing CNAME on add. The API returns `409` instead.
- **PTR:** records are left alone unless `updatePtr` is true. Windows Server 2012 R2 and older do not support the "leave alone" flag,
  so replacing an A or AAAA record there also deletes its old PTR.
- **AD-integrated zones:** deleting one removes it from the directory, so from every DNS server that holds it.
  Needs `?confirm=<zone>`, and never works on `ProtectedZones`. Add your AD domain's zone to that list.
- **Replication:** use one server per zone for reads and writes, because other DCs lag behind.
- **Audit:** one JSON line before each change and one after, joined by `id`. If the first cannot be written, the change is not made.

## Not included

Secondary, stub and forwarder zones can be listed but not created. No zone scopes, policies, DNSSEC, server settings,
or writing of SOA, CAA and other record types.

## Third-party files

`src/DnsGateway.Api/swagger` contains Swagger UI 5.36.0 (Apache License 2.0). Its `LICENSE` and `NOTICE` are in that folder.

## License

[MIT](LICENSE). Security reports: see [SECURITY.md](SECURITY.md). Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md).

This is an independent project, written from Microsoft's public protocol documents. It is not affiliated with or endorsed by
Microsoft. Microsoft, Windows and Active Directory are trademarks of the Microsoft group of companies.

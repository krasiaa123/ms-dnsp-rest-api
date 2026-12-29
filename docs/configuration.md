# Configuration

An installed service or IIS site reads `C:\ProgramData\MsDnsGateway\appsettings.json`. Elsewhere, the program reads `appsettings.json` in
its working folder. To use another file, set the environment variable `DNSGATEWAY_CONFIG` to its path. Restart after a change.

Single settings can also come from environment variables, with `__` between levels: `Gateway__Servers__dc1__Host`. If
`DNSGATEWAY_CONFIG` or an installed settings file is in use, the file wins.

## `Gateway` settings

| Setting | Default | Meaning |
|---|---|---|
| `Servers` | empty | The DNS servers callers may use, by short name |
| `ApiKeys` | empty | `Name` and `Sha256` for each key. Only the hash is stored |
| `Access` | empty | Who may do what. Empty means nobody can do anything |
| `ProtectedZones` | `_msdcs.*` | Zones that can never be deleted through the API. **Add your AD domain** |
| `WindowsAuthentication` | `false` | Accept Windows sign-in as well as API keys |
| `AllowInsecureHttp` | `false` | Accept plain HTTP from other machines. Only for use behind a proxy that ends TLS |
| `Swagger` | `true` | Serve Swagger UI at `/swagger` |
| `AuditFile` | `logs/audit.jsonl` | Audit log. The gateway does not start if it cannot write here |
| `CallTimeoutSeconds` | `30` | Time limit for one request to a DNS server |
| `MaxConnectionsPerServer` | `4` | Parallel connections per DNS server |

Lists such as `ProtectedZones` are merged with the program's own `appsettings.json` by position, so keep `_msdcs.*` as the first entry.

### `Servers`

| Setting | Default | Meaning |
|---|---|---|
| `Host` | required | Full host name. Kerberos does not work with an IP address |
| `Port` | automatic | Fixed RPC port. Without it, the gateway asks the server on TCP 135 |
| `ServiceClass` | `host` | First part of the Kerberos service name |

### `Access`

```json
{ "Principals": [ "CORP\\DNS-Admins", "apikey:orchestrator" ],
  "Servers": [ "dc1" ],
  "Zones": [ "*.lab.corp.example" ],
  "Permission": "Write" }
```

- `Principals`: a Windows group or user as `DOMAIN\name`, or `apikey:` and the key's name.
- `Zones`: `*` means all zones. `*.corp.example` covers the zones below `corp.example`, but not that zone itself.
- `Permission`: `Read`, `Write` (also change records) or `ZoneAdmin` (also create and delete zones).
- If several rules match, the highest permission wins. There are no deny rules.

A full example is in `src/DnsGateway.Api/appsettings.Example.json`.

## Audit log

Each change writes two JSON lines with the same `id`. The first (`"stage":"begin"`) has the caller, address, action, server, zone and the
values before and after. The second (`"stage":"end"`) has the `outcome`: `ok`, `failed`, or `unknown` if the connection broke.
If the first line cannot be written, the change is not made. The file is not rotated.

Find changes without a clear result:

```powershell
Get-Content audit.jsonl | ConvertFrom-Json | Group-Object id |
  Where-Object { -not ($_.Group.outcome -in 'ok', 'failed') }
```

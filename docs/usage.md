# Using the API

The examples use PowerShell and assume the DNS server is configured as `dc1`. For other languages, generate a client from
`/openapi.yaml`. To try calls in a browser, open `/swagger`.

## Sign in

With an API key, send it in the `X-Api-Key` header:

```powershell
$base    = 'http://localhost:5080/api/v1/servers'
$headers = @{ 'X-Api-Key' = $key }
Invoke-RestMethod $base -Headers $headers
```

With Windows sign-in turned on, drop the header and use `-UseDefaultCredentials`.

A new key comes from `DnsGateway.Api new-key`. It prints the key, for the client, and its hash, for the settings file.

## Zones

```powershell
# List the zones you can read, or read one
Invoke-RestMethod "$base/dc1/zones" -Headers $headers

# Create a zone. Defaults: stored in the AD domain partition, secure dynamic updates
Invoke-RestMethod "$base/dc1/zones" -Headers $headers -Method Post -ContentType 'application/json' -Body '{ "name": "app.local" }'

# Create the reverse zone for a network
Invoke-RestMethod "$base/dc1/zones" -Headers $headers -Method Post -ContentType 'application/json' -Body '{ "networkId": "10.20.30.0/24" }'
```

`storage` is `Domain`, `Forest`, `Legacy` or `File`. `dynamicUpdate` is `None`, `Secure` or `NonsecureAndSecure`.
A reverse network needs /8, /16 or /24 for IPv4, or a multiple of 4 for IPv6.
Check the reply for `warning`: the zone was created, but a setting was not applied.

## Records

```powershell
$records = "$base/dc1/zones/app.local/records"

# Add
$record = Invoke-RestMethod $records -Headers $headers -Method Post -ContentType 'application/json' -Body '{
  "name": "web01", "type": "A", "ttl": 3600, "data": { "address": "10.20.30.41" }
}'

# Find by name and type. Giving the name is much faster than reading a large zone
(Invoke-RestMethod "${records}?name=web01&type=A" -Headers $headers).items

# Change the address. If-Match refuses the change if someone changed the record since you read it
$change = $headers + @{ 'If-Match' = $record.etag }
$record = Invoke-RestMethod "$records/$($record.id)" -Headers $change -Method Put -ContentType 'application/json' -Body '{
  "type": "A", "ttl": 300, "data": { "address": "10.20.30.42" }
}'

# Delete
Invoke-RestMethod "$records/$($record.id)" -Headers $headers -Method Delete
```

| Type | Fields in `data` |
|---|---|
| A, AAAA | `address` |
| CNAME, DNAME, NS, PTR | `target` |
| MX | `preference`, `target` |
| SRV | `priority`, `weight`, `port`, `target` |
| TXT | `strings`: a list, each at most 255 bytes |

- **Names** are relative to the zone. Use `@` for the zone itself.
- **Targets** are always full names, with or without the final dot. `web01` means `web01.`, not `web01.app.local`.
- **IDs** change when the data changes, so use the `id` from the latest reply. A TTL change keeps the ID.
- **Rename:** not possible. Add a new record and delete the old one.
- **Lists** return 1,000 records by default. Use `skip` and `take` (at most 10,000). `total` is the full count.
- **PTR records** are left alone unless you send `"updatePtr": true`, or `?updatePtr=true` on a delete.
- **SOA and other types** can be read, but not changed.

## Delete a zone

This deletes the zone and all its records. An AD-integrated zone disappears from every DNS server that holds it, so the zone name must be
given twice. Zones in `ProtectedZones` cannot be deleted.

```powershell
Invoke-RestMethod "$base/dc1/zones/app.local?confirm=app.local" -Headers $headers -Method Delete
Invoke-RestMethod "$base/dc1/zones/30.20.10.in-addr.arpa?confirm=30.20.10.in-addr.arpa" -Headers $headers -Method Delete
```

## Errors

Errors are JSON with `title`, `status` and usually `detail`. If the DNS server gave a code, it is in `win32`.

| Status | Meaning | What to do |
|---|---|---|
| 400 | Invalid request | Read `detail` |
| 401 | No key, a wrong key, or no Windows sign-in | Check the header |
| 403 | No access rule allows this, or the zone is protected | Ask the gateway's administrator |
| 404 | Not found, or the record's data has changed | Read it again |
| 409 | It exists already, or it conflicts with a CNAME | Change the existing record instead |
| 412 | The record changed since you read it | Read it again |
| 502 | The DNS server refused | If `detail` names the gateway's own account, that account lacks DNS rights |
| 503 | The DNS server cannot be reached, nothing was changed | Try again later |
| 504 | The connection broke during a change | **Read before you retry.** The change may have been made |

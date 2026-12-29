# How it works

```
HTTP request
  Program.cs          error handling, HTTPS check, sign-in
  Endpoints.cs        access rule, input checks, one change at a time per name, audit
  DnsConnections.cs   pooled connections, time limit
  DnsServerClient.cs  DNS calls and stale checks
  DceRpcConnection.cs RPC packets, signing and encryption
        | TCP
  dns.exe on the DNS server
```

## Connecting

1. The endpoint mapper on TCP 135 returns the DNS service's dynamic port, unless `Port` is set.
2. The client binds to interface `50abc2a4-574d-40b3-9d66-ee4fd5fba076`, version 5.0.
3. Kerberos signs in as the gateway's own process identity, in three steps (AP-REQ, AP-REP, AP-REP). There is no NTLM fallback.
4. Every packet after that is signed and encrypted (packet privacy), including the header if the server supports it.

Windows uses SSPI, and Linux uses MIT GSSAPI. Both sit behind `IRpcSecurityContext`. A connection handles one call at a time and is reused
for up to 30 minutes, or 2 minutes when idle.

## Calls used

| Method | Number | Used for |
|---|---|---|
| `R_DnssrvOperation2` | 5 | Create and delete zones, set zone properties |
| `R_DnssrvQuery2` | 6 | Read one zone |
| `R_DnssrvComplexOperation2` | 7 | List zones, one call per zone type |
| `R_DnssrvEnumRecords2` | 8 | Read records |
| `R_DnssrvUpdateRecord2` | 9 | Add, replace and delete records |

Reading a whole zone walks its tree of names, so a deep zone needs several calls. Reading one name takes one call.

## Changing records

The protocol has no locks, and Windows does not refuse stale changes. So a change works like this:

1. Lock the name inside this process.
2. Read the record, and compare its ID and, if sent, `If-Match`.
3. Write the audit line.
4. Read the name again on the connection that makes the change. Stop if the record is gone or the new one exists already.
5. Send the update with the exact old data. Write the outcome to the audit log.

Another tool or a second gateway can still change the record between steps 4 and 5. That gap is short, but it cannot be closed.

## Record IDs and ETags

DNS records have no ID. The gateway builds one from the name, the type and a hash of the data, so it can find a record without reading the
whole zone. The ETag also covers the TTL. Case and final dots in target names do not matter to either.

## Specifications

- [MS-DNSP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dnsp/4181e2e1-dd62-45ba-8ed2-e7129585302c): the DNS calls and record formats
- MS-RPCE and MS-KILE: Windows RPC and Kerberos

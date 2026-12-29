"""End-to-end check of the REST API. Usage: api-smoke.py BASE_URL SERVER ADMIN_KEY READER_KEY [UNREACHABLE_SERVER]
The reader key needs Read on "apismoke.local" only. Creates and deletes its own zones. Use a lab server."""
import json, sys, urllib.error, urllib.request
base, server, admin, reader = sys.argv[1:5]
dead = sys.argv[5] if len(sys.argv) > 5 else None
bad = 0
def call(method, path, body=None, key=admin, **headers):
    h = {"Content-Type": "application/json", **{k.replace("_", "-"): v for k, v in headers.items()}}
    if key: h["X-Api-Key"] = key
    r = urllib.request.Request(base + path, method=method, headers=h, data=json.dumps(body).encode() if body is not None else None)
    try: resp = urllib.request.urlopen(r)
    except urllib.error.HTTPError as e: resp = e
    raw = resp.read()
    return resp.status, (json.loads(raw) if raw and "json" in resp.headers.get("Content-Type", "") else raw)
def check(name, got, want):
    global bad
    ok = got == want
    bad += not ok
    print("  ok   " if ok else "  FAIL ", name, "" if ok else f"got {got!r}, want {want!r}")
S = f"/api/v1/servers/{server}"; Z = f"{S}/zones/apismoke.local"; R = Z + "/records"
A = lambda ip, **k: {"name": "web", "type": "A", "ttl": 300, "data": {"address": ip}, **k}
check("health needs no key", call("GET", "/healthz", key=None)[0], 200)
check("Swagger UI", call("GET", "/swagger", key=None)[0], 200)
check("Swagger UI serves only its own files", call("GET", "/swagger/LICENSE", key=None)[0], 404)
check("no key", call("GET", S + "/zones", key=None)[0], 401)
check("wrong key", call("GET", S + "/zones", key="nope")[0], 401)
check("unknown server", call("GET", "/api/v1/servers/nope/zones")[0], 404)
check("reader cannot create a zone", call("POST", S + "/zones", {"name": "apismoke.local"}, reader)[0], 403)
s, z = call("POST", S + "/zones", {"name": "apismoke.local"}); check("create zone", (s, z.get("storage"), z.get("dynamicUpdate")), (201, "Domain", "Secure"))
check("duplicate zone", call("POST", S + "/zones", {"name": "apismoke.local"})[0], 409)
check("reader sees only allowed zones", [x["name"] for x in call("GET", S + "/zones", key=reader)[1]], ["apismoke.local"])
s, a = call("POST", R, A("10.1.1.1")); check("add record", s, 201)
check("duplicate record", call("POST", R, A("10.1.1.1"))[0], 409)
check("read by returned id", call("GET", f"{R}/{a['id']}")[1].get("data"), {"address": "10.1.1.1"})
check("reader cannot write", call("POST", R, A("10.1.1.2"), reader)[0], 403)
check("bad address", call("POST", R, A("10.1"))[0], 400)
check("unknown field", call("POST", R, A("10.1.1.2", nonsense=1))[0], 400)
check("name outside the zone", call("POST", R, {**A("10.1.1.2"), "name": "x.other.example."})[0], 400)
check("PUT with stale ETag", call("PUT", f"{R}/{a['id']}", A("10.1.1.3"), If_Match='"old"')[0], 412)
s, b = call("PUT", f"{R}/{a['id']}", A("10.1.1.3"), If_Match=a["etag"]); check("PUT", (s, b["data"]["address"]), (200, "10.1.1.3"))
check("old id is gone", call("GET", f"{R}/{a['id']}")[0], 404)
s, t = call("PUT", f"{R}/{b['id']}", {**A("10.1.1.3"), "ttl": 900}); check("TTL change keeps the id", (s, t["id"] == b["id"], t["ttl"]), (200, True, 900))
check("TTL stored", call("GET", f"{R}/{b['id']}")[1]["ttl"], 900)
s, c1 = call("POST", R, {"name": "www", "type": "CNAME", "data": {"target": "Web.apismoke.local"}}); check("add CNAME", s, 201)
check("CNAME readable by returned id", call("GET", f"{R}/{c1['id']}")[0], 200)
check("second CNAME is refused", call("POST", R, {"name": "www", "type": "CNAME", "data": {"target": "x.example."}})[0], 409)
check("list by name and type", call("GET", R + "?name=web&type=A")[1]["total"], 1)
check("paging", len(call("GET", R + "?take=2")[1]["items"]), 2)
check("SOA cannot be deleted", call("DELETE", f"{R}/{call('GET', R + '?name=@&type=SOA')[1]['items'][0]['id']}")[0], 400)
check("delete record", call("DELETE", f"{R}/{b['id']}")[0], 204)
check("delete again", call("DELETE", f"{R}/{b['id']}")[0], 404)
s, r = call("POST", S + "/zones", {"networkId": "10.77.0.0/16"}); check("reverse zone", (s, r.get("name"), r.get("isReverse")), (201, "77.10.in-addr.arpa", True))
for special in ("..AllZones", "..Cache", "..RootHints"):
    check(f"zone {special}", call("DELETE", f"{S}/zones/{special}?confirm={special}")[0], 400)
check("protected zone", call("DELETE", f"{S}/zones/_msdcs.lab.test?confirm=_msdcs.lab.test")[0], 403)
check("delete zone without confirm", call("DELETE", Z)[0], 400)
check("delete zone", call("DELETE", Z + "?confirm=apismoke.local")[0], 204)
check("delete reverse zone", call("DELETE", f"{S}/zones/77.10.in-addr.arpa?confirm=77.10.in-addr.arpa")[0], 204)
check("zone is gone", call("GET", Z)[0], 404)
if dead: check("unreachable server", call("GET", f"/api/v1/servers/{dead}/zones")[0], 503)
print("FAILED" if bad else "all passed", bad or ""); sys.exit(bool(bad))

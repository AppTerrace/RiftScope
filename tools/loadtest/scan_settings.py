import json, sys, httpx
fx = json.load(open("/home/user/loadtest/riftscope/fixture.json"))
c = httpx.Client(base_url="http://127.0.0.1:8000", headers={"X-RiftScope-CSRF": "1"}, timeout=30)
c.post("/api/auth/login", json={"email": fx["admin"]["email"], "password": fx["admin"]["password"]}).raise_for_status()
cur = c.get("/api/system/scan-settings").json()
print("current:", json.dumps(cur)[:300])
if len(sys.argv) > 1:
    r = c.put("/api/system/scan-settings", json={"max_concurrent_scans": int(sys.argv[1])})
    print("put:", r.status_code, r.text[:200])

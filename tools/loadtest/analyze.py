"""Per-stage summary of one run directory: throughput, errors, latency percentiles, CPU and memory.
usage: analyze.py RUN_DIR [--by-name] [--warmup 12]"""
import csv, json, sys
from collections import defaultdict

run = sys.argv[1]
by_name = "--by-name" in sys.argv
warm = float(sys.argv[sys.argv.index("--warmup") + 1]) if "--warmup" in sys.argv else 12.0
stages = json.load(open(f"{run}/stages.json"))
reqs = [(float(r["t"]), r["name"], float(r["ms"]), r["ok"] == "1", r["error"]) for r in csv.DictReader(open(f"{run}/requests.csv"))]
res = list(csv.DictReader(open(f"{run}/resources.csv")))


def pct(v, p):
    if not v:
        return 0.0
    v = sorted(v)
    return v[min(len(v) - 1, int(round(p / 100 * (len(v) - 1))))]


def avg(xs):
    return sum(xs) / len(xs) if xs else 0.0


summary = []
for st in stages:
    a, b = st["start"] + min(warm, (st["end"] - st["start"]) / 3), st["end"]
    rs = [r for r in reqs if a <= r[0] < b]
    ms = [r[2] for r in rs if r[3]]
    fails = [r for r in rs if not r[3]]
    rr = [r for r in res if a <= float(r["t"]) < b]
    col = lambda k: [float(r[k]) for r in rr]
    row = {"users": st["users"], "secs": round(b - a), "requests": len(rs), "rps": round(len(rs) / (b - a), 1),
           "err_pct": round(100 * len(fails) / len(rs), 2) if rs else 0.0,
           "p50": round(pct(ms, 50)), "p95": round(pct(ms, 95)), "p99": round(pct(ms, 99)), "max": round(max(ms) if ms else 0),
           "api_cpu": round(avg(col("api_cpu"))), "api_cpu_max": round(max(col("api_cpu"), default=0)),
           "pg_cpu": round(avg(col("pg_cpu"))), "nginx_cpu": round(avg(col("nginx_cpu"))), "locust_cpu": round(avg(col("locust_cpu"))),
           "api_rss": round(max(col("api_rss_mb"), default=0)), "pg_mem": round(max(col("pg_pss_mb"), default=0)),
           "pg_backends": round(max(col("pg_backends"), default=0)), "api_threads": round(max(col("api_threads"), default=0))}
    errs = defaultdict(int)
    for f in fails:
        errs[f"{f[1]}: {f[4][:70]}"] += 1
    row["errors"] = dict(sorted(errs.items(), key=lambda kv: -kv[1])[:6])
    if by_name:
        names = defaultdict(list)
        for r in rs:
            names[r[1]].append(r)
        row["by_name"] = {n: {"n": len(v), "p50": round(pct([x[2] for x in v if x[3]], 50)), "p95": round(pct([x[2] for x in v if x[3]], 95)),
                              "err": sum(1 for x in v if not x[3])} for n, v in sorted(names.items())}
    summary.append(row)
json.dump(summary, open(f"{run}/summary.json", "w"), indent=1)
hdr = ["users", "rps", "err_pct", "p50", "p95", "p99", "max", "api_cpu", "pg_cpu", "nginx_cpu", "locust_cpu", "api_rss", "pg_mem", "pg_backends", "api_threads"]
print(" ".join(f"{h:>11}" for h in hdr))
for row in summary:
    print(" ".join(f"{row[h]:>11}" for h in hdr))
    for e, n in row["errors"].items():
        print(f"      ! {n} x {e}")
    if by_name:
        for n, v in row["by_name"].items():
            print(f"        {n:<52} n={v['n']:<6} p50={v['p50']:<6} p95={v['p95']:<6} err={v['err']}")

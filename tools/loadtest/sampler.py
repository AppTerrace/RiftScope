"""Sample CPU and memory of the server-side process groups once a second.
usage: sampler.py OUT_CSV api_pidfile [dbname]"""
import csv, subprocess, sys, time
import psutil

out, pidfile = sys.argv[1], sys.argv[2]
dbname = sys.argv[3] if len(sys.argv) > 3 else ""
api_pid = int(open(pidfile).read().strip())
NCPU = psutil.cpu_count()


def groups():
    g = {"api": [], "postgres": [], "nginx": [], "locust": [], "worker": []}
    for p in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            name, cmd = p.info["name"] or "", " ".join(p.info["cmdline"] or [])
            if p.pid == api_pid or api_pid in [a.pid for a in p.parents()]:
                g["api"].append(p)
            elif name.startswith("postgres"):
                g["postgres"].append(p)
            elif name == "nginx":
                g["nginx"].append(p)
            elif "locust" in cmd and "sampler" not in cmd:
                g["locust"].append(p)
            elif "app.worker" in cmd:
                g["worker"].append(p)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return g


cache = {}
def cpu(procs):
    tot = 0.0
    for p in procs:
        try:
            q = cache.setdefault(p.pid, p)
            tot += q.cpu_percent(None)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            cache.pop(p.pid, None)
    return tot


def mem(procs, pss=False):
    tot = 0
    for p in procs:
        try:
            tot += p.memory_full_info().pss if pss else p.memory_info().rss
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return tot / 1e6


f = open(out, "w", newline="")
w = csv.writer(f)
w.writerow(["t", "api_cpu", "pg_cpu", "nginx_cpu", "locust_cpu", "worker_cpu", "api_rss_mb", "pg_pss_mb", "nginx_rss_mb",
            "worker_rss_mb", "api_threads", "pg_backends", "host_cpu", "host_mem_used_mb"])
cpu([p for ps in groups().values() for p in ps]); psutil.cpu_percent(None)
i, pg_mem = 0, 0.0
while True:
    time.sleep(1.0)
    g = groups()
    if i % 5 == 0:
        pg_mem = mem(g["postgres"], pss=True)
    try:
        threads = sum(p.num_threads() for p in g["api"])
    except psutil.Error:
        threads = 0
    backends = sum(1 for p in g["postgres"] if dbname and dbname in " ".join(p.info["cmdline"] or []))
    w.writerow([f"{time.time():.1f}", f"{cpu(g['api']):.0f}", f"{cpu(g['postgres']):.0f}", f"{cpu(g['nginx']):.0f}",
                f"{cpu(g['locust']):.0f}", f"{cpu(g['worker']):.0f}", f"{mem(g['api']):.0f}", f"{pg_mem:.0f}",
                f"{mem(g['nginx']):.0f}", f"{mem(g['worker']):.0f}", threads, backends,
                f"{psutil.cpu_percent(None) * NCPU:.0f}", f"{psutil.virtual_memory().used / 1e6:.0f}"])
    f.flush(); i += 1

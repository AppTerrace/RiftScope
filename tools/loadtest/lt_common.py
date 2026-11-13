"""Shared pieces for the Locust runs: a per-request CSV log and a stepped load shape.

Environment:
  STAGES   "users:seconds,users:seconds,…"  e.g. "10:60,25:60,50:60"
  OUT      directory for requests.csv and stages.json
  THINK    "min,max" seconds between page views (default per user class)
"""
import csv, json, os, time
from locust import LoadTestShape, events

OUT = os.environ.get("OUT", ".")
os.makedirs(OUT, exist_ok=True)
_f = open(os.path.join(OUT, "requests.csv"), "w", newline="", buffering=1 << 20)
_w = csv.writer(_f)
_w.writerow(["t", "name", "method", "ms", "ok", "bytes", "error"])


@events.request.add_listener
def _log(request_type, name, response_time, response_length, exception, start_time=None, **kw):
    _w.writerow([f"{time.time():.3f}", name, request_type, f"{response_time:.1f}",
                 0 if exception else 1, response_length or 0, (str(exception)[:120] if exception else "")])


@events.quitting.add_listener
def _close(**kw):
    _f.flush(); _f.close()


def think(default):
    v = os.environ.get("THINK")
    if not v:
        return default
    a, b = (float(x) for x in v.split(","))
    return (a, b)


def parse_stages():
    out = []
    for part in os.environ.get("STAGES", "10:30").split(","):
        u, s = part.split(":")
        out.append((int(u), int(s)))
    return out


class StepShape(LoadTestShape):
    """Hold each user count for its duration; new users arrive over ~8 s."""
    stages = parse_stages()
    t0 = None

    def tick(self):
        if self.t0 is None:
            self.t0 = time.time()
            edges, t = [], self.t0
            for users, secs in self.stages:
                edges.append({"users": users, "start": t, "end": t + secs})
                t += secs
            json.dump(edges, open(os.path.join(OUT, "stages.json"), "w"))
        run = self.get_run_time()
        prev = 0
        for users, secs in self.stages:
            if run < secs:
                return users, max(1.0, abs(users - prev) / 8.0)
            run -= secs
            prev = users
        return None

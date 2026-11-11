"""Decompile an APK the way the worker does, and say whether it worked.

    docker compose exec -T worker python - /tmp/smoke.apk < check_decompile.py

Run inside the worker container, as the image's service user: jadx and apktool
being on PATH does not show that they can run there. Exits non-zero unless jadx
wrote the app's source and apktool decoded its manifest.
"""

import logging
import sys

from app.apk import decompile

PACKAGE = "com.riftscope.smoke"
ACTIVITY = f"{PACKAGE}.MainActivity"

# A decompiler that stops has the end of its output logged: show it.
logging.basicConfig(level=logging.INFO, stream=sys.stderr)

problems: list[str] = []
with decompile.decompile(sys.argv[1]) as dec:
    print(f"seconds: {dec.seconds}")
    for note in dec.notes:
        print(f"note: {note}")
    if dec.sources is None:
        problems.append("jadx wrote no source")
    if dec.resources is None:
        problems.append("apktool decoded no AndroidManifest.xml")
    review = decompile.review(dec, package=PACKAGE, components=[ACTIVITY], exported=[ACTIVITY])

print(f"stats: {review.stats}")
chosen = {excerpt["path"]: excerpt for excerpt in review.excerpts}
print(f"chosen for review: {sorted(chosen)}")
hosts = [host["host"] for host in review.endpoints.as_dict()["hosts"]]
print(f"hosts: {hosts}")

source = "com/riftscope/smoke/MainActivity.java"
if not problems:
    if source not in chosen:
        problems.append(f"{source} was not chosen for review")
    elif "WebView JavaScript bridge" not in chosen[source]["why"]:
        problems.append(f"{source} was chosen for {chosen[source]['why']}, not its WebView")
    if "AndroidManifest.xml" not in chosen:
        problems.append("the decoded AndroidManifest.xml was not chosen for review")
    if "api.smoke.riftscope.test" not in hosts:
        problems.append("the URL in the app's code was not found")

for problem in problems:
    print(f"FAILED: {problem}", file=sys.stderr)
sys.exit(1 if problems else 0)

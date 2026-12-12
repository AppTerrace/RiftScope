#!/bin/sh
# A RiftScope for the benchmark, from this checkout, on this host:
#
#   tools/benchmark/stack.sh start    its own database, migrations, the API on
#                                     127.0.0.1:8088 with scans run in-process
#   tools/benchmark/stack.sh stop
#
# It needs PostgreSQL on localhost with the role the tests use
# (riftscope/riftscope), and uv. ZAP and Chromium are used where they are
# installed (RS_ZAP_PATH, RS_CHROMIUM_PATH). The stack made by compose.yaml
# serves as well: give run.py its address and the administrator's password.
#
# A callback listener, for the tests that hand a target an address to fetch
# (the out-of-band check, the fetch test of GraphQL mutations): set
# RS_BENCHMARK_CALLBACK to the address the targets reach this host at — for
# containers on Docker's default bridge, http://172.17.0.1:8787 — and the
# listener is started and stopped with the API. Without it there is none, the
# plans say so, and those tests are not sent.
#
# The license: an install without one runs as Community, which has neither
# the destructive classes nor a login. This script installs an Enterprise
# license signed with the development vendor key, which an instance trusts
# only when started with RS_TRUST_DEV_VENDOR_KEY=true — as here, and never in
# production.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
api=$(cd "$here/../../api" && pwd)
run=${RS_BENCHMARK_RUN:-${TMPDIR:-/tmp}/riftscope-benchmark}
port=${RS_BENCHMARK_PORT:-8088}
db=${RS_BENCHMARK_DATABASE:-riftscope_benchmark}
password=${RS_ADMIN_PASSWORD:-Benchmark-admin-2026}

export RS_DATABASE_URL="postgresql+psycopg://riftscope:riftscope@localhost:5432/$db"
export RS_SECRET_KEY="${RS_SECRET_KEY:-benchmark-secret-key-not-for-production-0123456789}"
# RiftScope makes the first administrator with the password of
# RS_ADMIN_PASSWORD and has them choose their own at the first sign-in. The
# stack does that sign-in: "$first" is what the account is made with, and
# "$password" what the benchmark signs in with from then on.
first="${password}-first"
export RS_ADMIN_PASSWORD="$first"
export RS_TRUST_DEV_VENDOR_KEY=true
export RS_PUBLIC_URL="http://127.0.0.1:$port"
export RS_OFFLINE_DATA_DIR="$run/offline-data"
export RS_SCAN_WORKER=embedded
# The benchmark's targets run on this machine (127.0.0.1) or beside it: a lab,
# which is what "none" is for. An installation denies its own addresses.
export RS_SCAN_DENIED_NETWORKS="${RS_SCAN_DENIED_NETWORKS:-none}"
if [ -n "${RS_BENCHMARK_CALLBACK:-}" ]; then
    export RS_OAST_PUBLIC_URL="$RS_BENCHMARK_CALLBACK"
    export RS_OAST_PORT="${RS_BENCHMARK_CALLBACK##*:}"
fi

case "${1:-}" in
start)
    mkdir -p "$run"
    PGPASSWORD=riftscope psql -h localhost -U riftscope -d postgres -q \
        -c "DROP DATABASE IF EXISTS \"$db\" WITH (FORCE)" -c "CREATE DATABASE \"$db\""
    cd "$api"
    uv run alembic upgrade head >"$run/migrate.log" 2>&1
    uv run python -m app.seed >>"$run/migrate.log" 2>&1
    nohup uv run uvicorn app.main:app --host 127.0.0.1 --port "$port" >"$run/api.log" 2>&1 &
    echo $! >"$run/api.pid"
    if [ -n "${RS_BENCHMARK_CALLBACK:-}" ]; then
        nohup uv run python -m app.oast >"$run/oast.log" 2>&1 &
        echo $! >"$run/oast.pid"
    fi
    i=0
    until curl -fsS --noproxy '*' "http://127.0.0.1:$port/api/health" >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -lt 60 ] || { echo "the API did not come up: see $run/api.log" >&2; exit 1; }
        sleep 1
    done
    uv run python "$here/riftscope.py" choose-password "http://127.0.0.1:$port" \
        "${RS_ADMIN_EMAIL:-admin@riftscope.local}" "$first" "$password"
    uv run python "$here/license.py" "http://127.0.0.1:$port" "$password"
    echo "RiftScope for the benchmark: http://127.0.0.1:$port (log: $run/api.log)"
    echo "  python tools/benchmark/run.py --api http://127.0.0.1:$port --password '$password' --start"
    ;;
stop)
    [ -f "$run/api.pid" ] && kill "$(cat "$run/api.pid")" 2>/dev/null || true
    [ -f "$run/oast.pid" ] && kill "$(cat "$run/oast.pid")" 2>/dev/null || true
    rm -f "$run/api.pid" "$run/oast.pid"
    ;;
*)
    echo "usage: $0 start|stop" >&2
    exit 2
    ;;
esac

#!/bin/bash
# Start/stop the two APIs the way their images do (one uvicorn process), pinned to chosen cores.
#   svc.sh rs start [cpus] [workers]     svc.sh us start [cpus] [workers]     svc.sh rs|us stop
#   svc.sh pg pin [cpus]                 pin every Postgres process (new backends inherit)
L=/home/user/loadtest
case "$1:$2" in
  rs:stop) [ -f $L/run/rs-api.pid ] && pkill -TERM -P "$(cat $L/run/rs-api.pid)" 2>/dev/null; kill "$(cat $L/run/rs-api.pid)" 2>/dev/null; sleep 2; pkill -KILL -f "uvicorn .* --port 8000" 2>/dev/null; true;;
  us:stop) [ -f $L/run/us-api.pid ] && pkill -TERM -P "$(cat $L/run/us-api.pid)" 2>/dev/null; kill "$(cat $L/run/us-api.pid)" 2>/dev/null; sleep 2; pkill -KILL -f "uvicorn .* --port 8100" 2>/dev/null; true;;
  rs:start) . $L/rs.env; cd /home/user/RiftScope/api
    W=${4:-1}; EXTRA="${UVICORN_ARGS:-}"; [ "$W" != 1 ] && EXTRA="$EXTRA --workers $W"
    taskset -c "${3:-0}" nohup .venv/bin/uvicorn ${APP:-app.main:app} --host 127.0.0.1 --port 8000 $EXTRA > $L/logs/rs-api.log 2>&1 &
    echo $! > $L/run/rs-api.pid
    for i in $(seq 1 40); do curl -sf -m 2 localhost:8000/api/health >/dev/null && break; sleep 0.5; done; curl -s -m 2 localhost:8000/api/health; echo;;
  us:start) . $L/us.env; cd /home/user/UpdateServer/server
    W=${4:-1}; EXTRA="${UVICORN_ARGS:-}"; [ "$W" != 1 ] && EXTRA="$EXTRA --workers $W"
    taskset -c "${3:-0}" nohup .venv/bin/uvicorn ${APP:-app.main:app} --host 127.0.0.1 --port 8100 --proxy-headers --forwarded-allow-ips='*' $EXTRA > $L/logs/us-api.log 2>&1 &
    echo $! > $L/run/us-api.pid
    for i in $(seq 1 40); do curl -sf -m 2 localhost:8100/api/health >/dev/null && break; sleep 0.5; done; curl -s -m 2 localhost:8100/api/health; echo;;
  pg:pin) for p in $(pgrep -x postgres); do taskset -a -cp "${3:-1}" $p >/dev/null; done; taskset -cp "$(head -1 $L/pg/data/postmaster.pid)";;
  *) echo "usage: svc.sh rs|us start [cpus] [workers] | rs|us stop | pg pin [cpus]"; exit 2;;
esac

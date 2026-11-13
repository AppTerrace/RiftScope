#!/bin/bash
# usage: run.sh LABEL LOCUSTFILE USERCLASS HOST STAGES API_PIDFILE DBNAME [extra env as K=V ...]
set -u
LABEL=$1; FILE=$2; CLASS=$3; HOST=$4; STAGES=$5; PIDFILE=$6; DB=$7; shift 7
H=/home/user/loadtest/harness; V=/home/user/loadtest/venv/bin
OUT=/home/user/loadtest/results/$LABEL; rm -rf "$OUT"; mkdir -p "$OUT"
for kv in "$@"; do export "$kv"; done
export OUT STAGES
$V/python $H/sampler.py "$OUT/resources.csv" "$PIDFILE" "$DB" & SP=$!
sleep 1.5
( cd $H && taskset -c ${LOCUST_CPUS:-3} $V/locust -f "$FILE" --headless --host "$HOST" --only-summary --stop-timeout 3 $CLASS > "$OUT/locust.log" 2>&1 )
sleep 1; kill $SP 2>/dev/null
$V/python $H/analyze.py "$OUT" ${ANALYZE_ARGS:-}

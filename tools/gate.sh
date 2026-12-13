#!/usr/bin/env bash
# The gate: the checks of .github/workflows/ci.yml, run on this machine.
#
#   tools/gate.sh quick [TEST_FILE...]   lint, formatting, types, the migration
#                                        round trip, and the named test files
#                                        (paths under api/, e.g. tests/test_gate.py)
#   tools/gate.sh full [--shards N]      the above with the whole test suite, in
#                                        N parallel shards (default 4), and the
#                                        web app's lint, types, tests and build
#   ... --audit                          also ask the advisory databases about
#                                        the locked dependencies (needs a network)
#   ... --no-web                         leave the web app out of a full run
#   ... --images                         also build the two images and scan them
#                                        for known vulnerabilities (needs Docker
#                                        and a network)
#
# It needs PostgreSQL on localhost with the role the tests use
# (riftscope/riftscope), uv, and for the web app Node with pnpm. For
# a different server set RS_GATE_DB_BASE to the URL without a database name.
# Each shard of the suite gets its own database (riftscope_gate_1 ...): two runs of the suite
# on one database break each other (tests/conftest.py creates it afresh).
#
# The last line says how the gate ended; the exit status is 0 only if every
# step that ran passed. Logs are kept under $GATE_OUT (a fresh directory in
# $TMPDIR unless set). docs/adr/0003 says why this exists.
set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
mode=${1:-}
case "$mode" in
quick | full) shift ;;
*)
    sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac

shards=4
audit=0
web=1
images=0
files=()
while [ $# -gt 0 ]; do
    case "$1" in
    --shards)
        if [[ ! ${2:-} =~ ^[1-9][0-9]{0,3}$ ]]; then
            echo "gate: --shards needs a positive number of test shards" >&2
            exit 2
        fi
        shards=$2
        shift
        ;;
    --audit) audit=1 ;;
    --no-web) web=0 ;;
    --images) images=1 ;;
    -*)
        echo "gate: unknown option $1" >&2
        exit 2
        ;;
    *) files+=("$1") ;;
    esac
    shift
done

# Record the input tree before creating logs, including staged and new files.
revision=unknown
if head=$(git -C "$root" rev-parse --short HEAD 2>/dev/null); then
    revision=$head
    if changes=$(git -C "$root" status --porcelain=v1 --untracked-files=normal 2>/dev/null); then
        if [[ -n $changes ]]; then revision+=" with uncommitted changes"; fi
    else
        revision+=" (worktree state unknown)"
    fi
fi

out=${GATE_OUT:-$(mktemp -d "${TMPDIR:-/tmp}/riftscope-gate.XXXXXX")}
mkdir -p "$out"
db_base="${RS_GATE_DB_BASE:-postgresql+psycopg://riftscope:riftscope@localhost:5432}"

failed=()
summary=()

# step NAME DIRECTORY COMMAND...: run it, keep its log, note how it ended.
step() {
    local name=$1 dir=$2
    shift 2
    local log="$out/$(echo "$name" | tr ' /' '__').log" began=$SECONDS
    if (cd "$dir" && "$@") >"$log" 2>&1; then
        summary+=("PASS  $name ($((SECONDS - began))s)")
    else
        summary+=("FAIL  $name ($((SECONDS - began))s)  $log")
        failed+=("$name")
    fi
    echo "${summary[-1]}"
}

migrations() {
    export RS_DATABASE_URL="$db_base/riftscope_gate_m"
    uv run --frozen python -m tests.database &&
        uv run --frozen alembic upgrade head && uv run --frozen alembic check && uv run --frozen alembic downgrade base
}

# The commands below are the `run:` lines of the workflow's API job, in its
# order. tests/test_gate_script.py holds the two together.
step "api: lockfile" "$root/api" uv lock --check
step "api: ruff check" "$root/api" uv run --frozen ruff check .
step "api: ruff format" "$root/api" uv run --frozen ruff format --check .
step "api: mypy" "$root/api" uv run --frozen mypy app
step "api: migrations round trip" "$root/api" migrations
step "repo: support deadlines" "$root/api" uv run --frozen python ../tools/support_calendar.py
step "repo: standards alignment" "$root/api" uv run --frozen python ../tools/standards_watch.py --alignment
step "repo: review accuracy calculations" "$root/api" uv run --frozen python ../tools/review_accuracy.py --self-check
grep -hE '^(REVIEW|UNKNOWN|OVERDUE|ERROR)' "$out/repo:_support_deadlines.log" "$out/repo:_standards_alignment.log" || true
step "repo: secret scan" "$root/api" uv run --frozen python ../tools/secret_scan.py
step "repo: static checks" "$root/api" uv run --frozen python ../tools/static_checks.py

tests_line() { # the "N passed" line of a pytest log
    grep -E '^[0-9]+ (passed|failed)|^=+ .*(passed|failed|error)' "$1" | tail -1
}

if [ "$mode" = quick ]; then
    if [ ${#files[@]} -gt 0 ]; then
        export RS_DATABASE_URL="$db_base/riftscope_gate_q"
        summary+=("      selected: ${files[*]}")
        step "api: pytest selected" "$root/api" uv run --frozen pytest -q "${files[@]}"
        summary+=("      $(tests_line "$out/api:_pytest_selected.log")")
        echo "${summary[-1]}"
    fi
else
    # The suite's files dealt into shards, largest first, so that the shards
    # take about as long as each other.
    mapfile -t all < <(cd "$root/api" && ls -S tests/test_*.py)
    if (( shards > ${#all[@]} )); then
        echo "gate: more shards than API test files" >&2
        exit 2
    fi
    pids=()
    began=$SECONDS
    for n in $(seq 1 "$shards"); do
        part=()
        for i in "${!all[@]}"; do
            [ $((i % shards + 1)) -eq "$n" ] && part+=("${all[$i]}")
        done
        (
            cd "$root/api" &&
                RS_DATABASE_URL="$db_base/riftscope_gate_$n" uv run --frozen pytest -q -p no:cacheprovider "${part[@]}"
        ) >"$out/pytest-shard-$n.log" 2>&1 &
        pids+=($!)
    done
    for n in $(seq 1 "$shards"); do
        if wait "${pids[$((n - 1))]}"; then
            summary+=("PASS  api: pytest shard $n of $shards  $(tests_line "$out/pytest-shard-$n.log")")
        else
            summary+=("FAIL  api: pytest shard $n of $shards  $(tests_line "$out/pytest-shard-$n.log")  $out/pytest-shard-$n.log")
            failed+=("api: pytest shard $n")
        fi
        echo "${summary[-1]}"
    done
    echo "      (the suite took $((SECONDS - began))s)"
    # The AI evaluation's release gate (docs/ai-evaluation.md): the scripted
    # stand-in is asked every golden case and every planted injection text,
    # and the run is held against the stored baseline. A few seconds, no
    # network, no database, no model. It is not a `run:` line of the
    # workflow: there the same is run by the suite (tests/test_ai_evals_gate.py).
    step "api: AI evaluation (scripted stand-in)" "$root/api" uv run --frozen python -m app.ai.evals gate
    if [ "$web" = 1 ]; then
        step "web: install" "$root/web" pnpm install --frozen-lockfile
        step "web: eslint" "$root/web" pnpm lint
        step "web: typecheck" "$root/web" pnpm exec tsc -b
        step "web: unit tests" "$root/web" pnpm test
        step "web: build" "$root/web" pnpm build
    fi
fi

audit_api() {
    uv export --no-dev --no-hashes --no-emit-project --locked -o "$out/requirements.txt" &&
        uvx pip-audit -r "$out/requirements.txt" --no-deps --disable-pip
}
if [ "$audit" = 1 ]; then
    step "audit: api" "$root/api" audit_api
    step "audit: web" "$root/web" pnpm audit --prod
fi

if [ "$images" = 1 ]; then
    step "images: api" "$root" docker build -f deploy/Dockerfile.api -t riftscope/api:offline .
    step "images: web" "$root" docker build -f deploy/Dockerfile.web -t riftscope/web:offline .
    step "images: scan" "$root" deploy/image-scan.sh riftscope/api:offline riftscope/web:offline
fi

{
    echo "gate $mode at $revision, $(date -u +%Y-%m-%dT%H:%MZ)"
    printf '%s\n' "${summary[@]}"
} >"$out/summary.txt"

if [ ${#failed[@]} -gt 0 ]; then
    echo "gate: $mode FAILED (${#failed[@]}): ${failed[*]}. Logs in $out"
    exit 1
fi
echo "gate: $mode passed. Logs in $out"

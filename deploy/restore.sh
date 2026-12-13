#!/bin/sh
# Restore a backup made by deploy/backup.sh into a running stack.
#
#   deploy/restore.sh <backup directory> --yes
#
# Run it from the directory the stack is started from, with the stack up and
# RS_DATA_KEY and RS_SECRET_KEY the ones the backup was taken under (a data
# key that was replaced since: listed in RS_DATA_KEY_PREVIOUS). It REPLACES
# what is there: the database is emptied and loaded from the dump, and the
# content volume is replaced by the archive. --yes says you mean that.
#
# An encrypted backup (database.dump.enc, content.tar.gz.enc: what backup.sh
# writes unless told --plain) is decrypted by the api container as it is
# loaded; nothing decrypted is written to this machine's disk. Before
# anything is replaced, both files are checked against MANIFEST and decrypted
# once from end to end, so a backup under another key, cut short or changed
# is refused while the stack still holds what it held.
#
# The backup may be older than the images that run: the api applies the
# migrations a newer version needs when it starts again. A backup from a
# NEWER version than the images is refused.
#
# Another compose file or project: RS_COMPOSE, as for backup.sh.
set -eu

COMPOSE=${RS_COMPOSE:-docker compose}
from=${1:-}
encrypted=no
database=database.dump
content=content.tar.gz
if [ -n "$from" ] && [ -f "$from/database.dump.enc" ] && [ -f "$from/content.tar.gz.enc" ]; then
    encrypted=yes
    database=database.dump.enc
    content=content.tar.gz.enc
fi
if [ -z "$from" ] || [ ! -f "$from/$database" ] || [ ! -f "$from/$content" ] || [ ! -f "$from/MANIFEST" ]; then
    echo "usage: deploy/restore.sh <backup directory> --yes" >&2
    echo "       (a directory backup.sh wrote: database.dump.enc and content.tar.gz.enc," >&2
    echo "        or database.dump and content.tar.gz, with MANIFEST)" >&2
    exit 2
fi
if [ "${2:-}" != "--yes" ]; then
    echo "This replaces the database and the content of the running stack with $from." >&2
    echo "Say --yes to do it." >&2
    exit 2
fi

(cd "$from" && grep -E ' (database\.dump|content\.tar\.gz)(\.enc)?$' MANIFEST | sha256sum -c -)

if [ "$encrypted" = yes ]; then
    # While the api still runs and nothing has been touched: does this
    # installation hold the key, and do both files open from end to end?
    key=$(sed -n 's/^data_key=//p' "$from/MANIFEST")
    echo "Checking that the backup opens (encrypted under the data key ${key:-not named})"
    $COMPOSE exec -T api python -m app.atrest decrypt <"$from/$database" >/dev/null
    $COMPOSE exec -T api python -m app.atrest decrypt <"$from/$content" >/dev/null
fi

# The newest revision these images know, against the one the backup is at.
backup_rev=$(sed -n 's/^database_revision=//p' "$from/MANIFEST")
known=$($COMPOSE exec -T api sh -c 'ls alembic/versions | sed -n "s/^\([0-9][0-9]*\)_.*/\1/p" | sort | tail -1' | tr -d '\r')
if [ -n "$backup_rev" ] && [ -n "$known" ] && [ "$backup_rev" -gt "$known" ] 2>/dev/null; then
    echo "The backup is at database revision $backup_rev; these images know up to $known." >&2
    echo "Restore it into the version it was taken from (or a newer one)." >&2
    exit 1
fi

echo "Stopping what writes to the database"
$COMPOSE stop api >/dev/null
# The worker, where the stack has one running.
worker=$($COMPOSE ps --status running --services 2>/dev/null | grep -x worker || true)
if [ -n "$worker" ]; then $COMPOSE stop worker >/dev/null; fi

echo "Loading the database"
$COMPOSE exec -T db sh -c '
    psql -q -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 \
        -c "DROP SCHEMA public CASCADE" -c "CREATE SCHEMA public"
' >/dev/null
load_database() {
    $COMPOSE exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --exit-on-error'
}
if [ "$encrypted" = yes ]; then
    # The api is stopped: a container of its image decrypts, and nothing else
    # runs in it. A plain sh has no pipefail, so the left side's exit status
    # is carried in a file (the files were opened once above already).
    status=$(mktemp)
    {
        $COMPOSE run --rm -T --no-deps --entrypoint python api -m app.atrest decrypt <"$from/$database"
        echo $? >"$status"
    } | load_database
    opened=$(cat "$status")
    rm -f "$status"
    [ "$opened" = 0 ]
else
    load_database <"$from/$database"
fi

echo "Replacing the content volume"
# A container of the api image with the volume, and nothing running in it.
if [ "$encrypted" = yes ]; then
    $COMPOSE run --rm -T --no-deps --entrypoint sh api -c '
        dir="${RS_OFFLINE_DATA_DIR:-/data/offline}"
        find "$dir" -mindepth 1 -delete
        python -m app.atrest decrypt | tar -C "$dir" -xzf -
    ' <"$from/$content"
else
    $COMPOSE run --rm -T --no-deps --entrypoint sh api -c '
        dir="${RS_OFFLINE_DATA_DIR:-/data/offline}"
        find "$dir" -mindepth 1 -delete
        tar -C "$dir" -xzf -
    ' <"$from/$content"
fi

echo "Starting again (the api applies any migrations this version adds)"
# Only what was stopped: nothing is built or pulled by a restore.
$COMPOSE start api >/dev/null
if [ -n "$worker" ]; then $COMPOSE start worker >/dev/null; fi
echo "Restored from $from. Sign in and open Admin → System check."

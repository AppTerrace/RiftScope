#!/bin/sh
# Restore a backup made by deploy/backup.sh into a running stack.
#
#   deploy/restore.sh <backup directory> --yes
#
# Run it from the directory the stack is started from, with the stack up and
# RS_SECRET_KEY the one the backup was taken under. It REPLACES what is there:
# the database is emptied and loaded from the dump, and the content volume is
# replaced by the archive. --yes says you mean that.
#
# The backup may be older than the images that run: the api applies the
# migrations a newer version needs when it starts again. A backup from a
# NEWER version than the images is refused.
#
# Another compose file or project: RS_COMPOSE, as for backup.sh.
set -eu

COMPOSE=${RS_COMPOSE:-docker compose}
from=${1:-}
if [ -z "$from" ] || [ ! -f "$from/database.dump" ] || [ ! -f "$from/content.tar.gz" ]; then
    echo "usage: deploy/restore.sh <backup directory> --yes" >&2
    echo "       (a directory backup.sh wrote: database.dump, content.tar.gz, MANIFEST)" >&2
    exit 2
fi
if [ "${2:-}" != "--yes" ]; then
    echo "This replaces the database and the content of the running stack with $from." >&2
    echo "Say --yes to do it." >&2
    exit 2
fi

(cd "$from" && grep -E ' (database\.dump|content\.tar\.gz)$' MANIFEST | sha256sum -c -)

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
$COMPOSE exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --exit-on-error' \
    < "$from/database.dump"

echo "Replacing the content volume"
# A container of the api image with the volume, and nothing running in it.
$COMPOSE run --rm -T --no-deps --entrypoint sh api -c '
    dir="${RS_OFFLINE_DATA_DIR:-/data/offline}"
    find "$dir" -mindepth 1 -delete
    tar -C "$dir" -xzf -
' < "$from/content.tar.gz"

echo "Starting again (the api applies any migrations this version adds)"
# Only what was stopped: nothing is built or pulled by a restore.
$COMPOSE start api >/dev/null
if [ -n "$worker" ]; then $COMPOSE start worker >/dev/null; fi
echo "Restored from $from. Sign in and open Admin → System check."

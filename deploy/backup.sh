#!/bin/sh
# Back up a running RiftScope: the database and the content volume.
#
#   deploy/backup.sh [directory]          (default: ./backups)
#
# Run it from the directory the stack is started from. It writes
# <directory>/riftscope-<UTC time>/ with:
#
#   database.dump    pg_dump, custom format (everything RiftScope records)
#   content.tar.gz   the content volume: uploaded templates, content bundles,
#                    uploaded apps waiting for analysis
#   MANIFEST         the version, the database revision, sizes and checksums
#
# It does NOT contain RS_SECRET_KEY. That key encrypts the stored credentials
# of targets: a backup restored under another key has every target's login
# unreadable. Keep the key (your .env, or the platform's secret) with the
# backup, somewhere else than the backup.
#
# Another compose file or project: say how the stack is addressed in
# RS_COMPOSE, e.g.
#
#   RS_COMPOSE="docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml" \
#     deploy/backup.sh /srv/backups
#
# Scans may run while it is taken: pg_dump reads one consistent moment. A
# scan running at that moment is restored as one that was interrupted.
set -eu

COMPOSE=${RS_COMPOSE:-docker compose}
root=${1:-backups}
out="$root/riftscope-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out"
umask 077

echo "Backing up to $out"
# The database's own user and name, as its container has them.
$COMPOSE exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom --no-owner' \
    > "$out/database.dump"
$COMPOSE exec -T api sh -c 'tar -C "${RS_OFFLINE_DATA_DIR:-/data/offline}" -czf - .' \
    > "$out/content.tar.gz"

version=$($COMPOSE exec -T api python -c 'from app import APP_VERSION; print(APP_VERSION)' | tr -d '\r')
revision=$($COMPOSE exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "SELECT version_num FROM alembic_version"' | tr -d '\r')
{
    echo "taken_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "version=$version"
    echo "database_revision=$revision"
    (cd "$out" && sha256sum database.dump content.tar.gz)
} > "$out/MANIFEST"

# A dump that pg_restore cannot list is not a backup.
$COMPOSE exec -T db pg_restore --list < "$out/database.dump" > /dev/null
echo "Done: version $version, database revision $revision"
ls -l "$out"
echo "Keep RS_SECRET_KEY with it: without the key the stored target credentials cannot be read."

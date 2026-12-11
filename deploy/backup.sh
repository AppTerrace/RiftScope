#!/bin/sh
# Back up a running RiftScope: the database and the content volume.
#
#   deploy/backup.sh [directory] [--plain]          (default: ./backups)
#
# Run it from the directory the stack is started from. It writes
# <directory>/riftscope-<UTC time>/ with:
#
#   database.dump.enc       pg_dump, custom format (everything RiftScope
#                           records), encrypted
#   content.tar.gz.enc      the content volume: uploaded templates, content
#                           bundles, uploaded apps waiting for analysis,
#                           encrypted
#   MANIFEST                the version, the database revision, the data
#                           key's identifier, sizes and checksums
#
# Both files are encrypted by the api container, under a key derived from the
# installation's data key (RS_DATA_KEY; app/atrest.py): nothing readable
# touches the disk this script writes to. The checksums in MANIFEST are of
# the encrypted files, so a copy can be checked without the key.
#
# It does NOT contain the keys. Without RS_DATA_KEY the backup cannot be
# opened at all, and without RS_SECRET_KEY the audit log's checkpoints read
# as signed elsewhere. Keep both (your .env, or the platform's secrets) with
# the backup, somewhere else than the backup. MANIFEST names the data key by
# its identifier, which `python -m app.keys status` shows for a running
# stack.
#
# --plain writes database.dump and content.tar.gz unencrypted, as this script
# did before: for a destination that encrypts by itself.
#
# Another compose file or project: say how the stack is addressed in
# RS_COMPOSE, e.g.
#
#   RS_COMPOSE="docker compose --env-file deploy/offline.env -f deploy/docker-compose.offline.yml" \
#     deploy/backup.sh /srv/backups
#
# Scans may run while it is taken: pg_dump reads one consistent moment. A
# scan running at that moment is restored as one that was interrupted.
#
# How long backups are kept: RS_BACKUP_KEEP_DAYS (default 0: for good). With a
# number of days, once the new backup is made and has opened again, the
# backups in <directory> that this script made more than that many days ago
# are removed. Which ones is written to the installation's audit log first
# (action retention.sweep, class backup), and nothing is removed where that
# could not be written: the script then ends with status 4, the new backup
# made and the old ones still there. Only directories named as this script
# names them, holding a MANIFEST, are touched, by the time in their name.
# Copies kept elsewhere are yours to remove.
set -eu

COMPOSE=${RS_COMPOSE:-docker compose}
root=backups
plain=no
keep_days=${RS_BACKUP_KEEP_DAYS:-0}
case "$keep_days" in
'' | *[!0-9]*)
    echo "RS_BACKUP_KEEP_DAYS must be a number of days (0 keeps every backup)" >&2
    exit 2
    ;;
esac
for arg in "$@"; do
    case "$arg" in
    --plain) plain=yes ;;
    -*)
        echo "usage: deploy/backup.sh [directory] [--plain]" >&2
        exit 2
        ;;
    *) root=$arg ;;
    esac
done
out="$root/riftscope-$(date -u +%Y%m%dT%H%M%SZ)"
umask 077
mkdir -p "$out"

dump_database() {
    # The database's own user and name, as its container has them.
    $COMPOSE exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom --no-owner'
}
archive_content() {
    $COMPOSE exec -T api sh -c 'tar -C "${RS_OFFLINE_DATA_DIR:-/data/offline}" -czf - .'
}
encrypt() {
    $COMPOSE exec -T api python -m app.atrest encrypt
}
decrypt() {
    $COMPOSE exec -T api python -m app.atrest decrypt
}
# "$1 | encrypt > $2", failing when either side fails: a plain sh has no
# pipefail, so the left side's exit status is carried in a file.
encrypted_to() {
    status="$out/.status"
    {
        "$1"
        echo $? >"$status"
    } | encrypt >"$2"
    left=$(cat "$status")
    rm -f "$status"
    [ "$left" = 0 ]
}

echo "Backing up to $out"
if [ "$plain" = yes ]; then
    database=database.dump
    content=content.tar.gz
    dump_database >"$out/$database"
    archive_content >"$out/$content"
    echo "NOT encrypted (--plain): the files hold findings and evidence in the clear."
else
    database=database.dump.enc
    content=content.tar.gz.enc
    key=$($COMPOSE exec -T api python -m app.atrest key | tr -d '\r')
    encrypted_to dump_database "$out/$database"
    encrypted_to archive_content "$out/$content"
fi

version=$($COMPOSE exec -T api python -c 'from app import APP_VERSION; print(APP_VERSION)' | tr -d '\r')
revision=$($COMPOSE exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "SELECT version_num FROM alembic_version"' | tr -d '\r')
{
    echo "taken_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "version=$version"
    echo "database_revision=$revision"
    if [ "$plain" = yes ]; then
        echo "encrypted=no"
    else
        echo "encrypted=yes"
        echo "data_key=$key"
    fi
    (cd "$out" && sha256sum "$database" "$content")
} >"$out/MANIFEST"

# A dump that pg_restore cannot list is not a backup; nor is an encrypted file
# that does not open again.
if [ "$plain" = yes ]; then
    $COMPOSE exec -T db pg_restore --list <"$out/$database" >/dev/null
else
    status="$out/.status"
    {
        decrypt <"$out/$database"
        echo $? >"$status"
    } | $COMPOSE exec -T db pg_restore --list >/dev/null
    opened=$(cat "$status")
    rm -f "$status"
    [ "$opened" = 0 ]
    decrypt <"$out/$content" >/dev/null
fi
echo "Done: version $version, database revision $revision"
ls -l "$out"
if [ "$plain" = yes ]; then
    echo "Keep RS_DATA_KEY and RS_SECRET_KEY with it: without them the stored target credentials and evidence cannot be read."
else
    echo "Encrypted under the data key $key. Keep RS_DATA_KEY (and RS_SECRET_KEY) with it, somewhere else: without the key this backup cannot be opened."
fi

# ── Backups past their period ────────────────────────────────────────────────
[ "$keep_days" -gt 0 ] || exit 0
before=$(($(date -u +%s) - keep_days * 86400))
# GNU and BusyBox date read "@seconds"; BSD date reads "-r seconds".
cutoff=$(date -u -d "@$before" +%Y%m%dT%H%M%SZ 2>/dev/null || date -u -r "$before" +%Y%m%dT%H%M%SZ)
old=""
for dir in "$root"/riftscope-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z; do
    [ -d "$dir" ] && [ ! -L "$dir" ] && [ -f "$dir/MANIFEST" ] || continue
    [ "$dir" != "$out" ] || continue
    name=${dir##*/}
    # The names sort as their times do.
    if expr "x${name#riftscope-}" \< "x$cutoff" >/dev/null; then
        old="$old $name"
    fi
done
if [ -z "$old" ]; then
    echo "No backup in $root is older than $keep_days day(s)."
    exit 0
fi
# shellcheck disable=SC2086  # the names hold no spaces: the pattern above
if ! $COMPOSE exec -T api python -m app.retention backups-removed --days "$keep_days" $old; then
    echo "The backup was made. Backups older than $keep_days day(s) were NOT removed: the removal could not be written to the audit log." >&2
    exit 4
fi
for name in $old; do
    rm -rf -- "${root:?}/$name"
    echo "Removed $root/$name (older than $keep_days day(s))"
done

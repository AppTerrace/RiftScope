#!/bin/sh
# Start the API as the unprivileged service user.
#
# The image starts as root for one reason: a content volume made by an earlier
# image belongs to root, and the service user must be able to write to it.
# Hand it over, then drop privileges for everything that follows — migrations,
# the API, the scan engines and the decompilers it runs.
set -e
if [ "$(id -u)" = "0" ]; then
    chown -R riftscope:riftscope /data/offline 2>/dev/null || true
    exec setpriv --reuid=riftscope --regid=riftscope --init-groups -- "$@"
fi
exec "$@"

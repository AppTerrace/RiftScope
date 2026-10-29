#!/usr/bin/env sh
# Clear every project and its data (targets, verification, scans, findings,
# reports, AI proposals) while keeping users and their access. Runs
# api/tools/riftreset.py inside the running api container; every option is
# passed through.
#
#   deploy/reset-data.sh                    # dry run: show what would be deleted
#   deploy/reset-data.sh --execute          # delete, after typing the database name
#   deploy/reset-data.sh --execute --include-organizations --include-audit-log
#   deploy/reset-data.sh --help
#
# Uses the compose project of the current directory. For another compose file,
# set COMPOSE_FILE, e.g. COMPOSE_FILE=deploy/docker-compose.coolify.yml.
set -eu
exec docker compose exec api .venv/bin/python tools/riftreset.py "$@"

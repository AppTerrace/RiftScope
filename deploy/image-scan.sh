#!/bin/sh
# Ask the vulnerability databases about what is inside an image: the
# operating system's packages and the libraries of the programs it carries
# (Chromium, the JRE, Node, the Python environment, the engines).
#
#     deploy/image-scan.sh <image>...
#
# Ends 1 if an image holds a vulnerability rated HIGH or CRITICAL for which a
# fixed version exists and which deploy/image-scan-exceptions.yaml does not
# list; 0 otherwise. One without a fix yet is shown by `--all` and does not
# fail the scan: nothing in this repository could be changed to remove it.
#
#     deploy/image-scan.sh --all <image>...     # every severity, fixed or not; never fails
#
# The scanner is Trivy, run from its own image, named by tag and digest
# (RS_TRIVY_IMAGE). It reads the image from the Docker daemon on this
# machine and downloads its database; the image is sent nowhere.
# CI and the release job run this script (.github/workflows), and so does
# `tools/gate.sh ... --images`.
set -eu

TRIVY_IMAGE=${RS_TRIVY_IMAGE:-aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36}
DOCKER=${RS_DOCKER:-docker}
here=$(cd "$(dirname "$0")" && pwd)
exceptions=$here/image-scan-exceptions.yaml

all=no
if [ "${1:-}" = "--all" ]; then
    all=yes
    shift
fi
if [ $# -eq 0 ]; then
    echo "usage: deploy/image-scan.sh [--all] <image>..." >&2
    exit 2
fi

socket=${DOCKER_HOST:-unix:///var/run/docker.sock}
case "$socket" in
unix://*) socket=${socket#unix://} ;;
*)
    echo "image-scan: DOCKER_HOST must name a local socket (unix://...), not $socket" >&2
    exit 2
    ;;
esac

if [ "$all" = yes ]; then
    options="--exit-code 0"
else
    options="--severity HIGH,CRITICAL --ignore-unfixed --ignorefile /exceptions.yaml --exit-code 1"
fi

status=0
for image in "$@"; do
    echo "── $image"
    # shellcheck disable=SC2086  # the options are a list of words
    $DOCKER run --rm \
        -v "$socket:/var/run/docker.sock" \
        -v "$exceptions:/exceptions.yaml:ro" \
        -v riftscope-trivy-cache:/root/.cache \
        ${RS_TRIVY_RUN_ARGS:-} \
        "$TRIVY_IMAGE" image --scanners vuln --no-progress $options "$image" || status=1
done
exit $status

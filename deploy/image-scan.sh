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
#     deploy/image-scan.sh --sbom <directory> <image>...
#
# writes what each image holds as a CycloneDX file into <directory>
# (image-riftscope-api.cdx.json for riftscope/api:offline): every package of
# the operating system and of the programs inside, as the same scanner reads
# them. No vulnerability is looked up in this mode. A release carries these
# files beside the ones made from the lock files (tools/sbom.py), and
# `tools/sbom.py check` holds each to the CycloneDX 1.7 schema.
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
sbom=
if [ "${1:-}" = "--all" ]; then
    all=yes
    shift
elif [ "${1:-}" = "--sbom" ]; then
    sbom=${2:-}
    if [ -z "$sbom" ]; then
        echo "usage: deploy/image-scan.sh --sbom <directory> <image>..." >&2
        exit 2
    fi
    shift 2
fi
if [ $# -eq 0 ]; then
    echo "usage: deploy/image-scan.sh [--all | --sbom <directory>] <image>..." >&2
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

if [ -n "$sbom" ]; then
    mkdir -p "$sbom"
    for image in "$@"; do
        # riftscope/api:offline -> image-riftscope-api.cdx.json
        name=$(printf '%s' "${image%%:*}" | tr -c 'A-Za-z0-9._-' '-')
        out=$sbom/image-$name.cdx.json
        # The document comes out of the container on its standard output, so
        # that the file belongs to whoever runs this and not to root.
        # shellcheck disable=SC2086  # the options are a list of words
        $DOCKER run --rm \
            -v "$socket:/var/run/docker.sock" \
            -v riftscope-trivy-cache:/root/.cache \
            ${RS_TRIVY_RUN_ARGS:-} \
            "$TRIVY_IMAGE" image --format cyclonedx --quiet "$image" >"$out.part"
        # A scanner that failed leaves a short or empty file: not a list.
        grep -q '"bomFormat"' "$out.part" || {
            echo "image-scan: no CycloneDX document came out for $image" >&2
            rm -f "$out.part"
            exit 1
        }
        mv "$out.part" "$out"
        echo "$out"
    done
    exit 0
fi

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

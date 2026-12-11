#!/bin/sh
# Save the images an air-gapped installation runs into one file, with a
# checksum file and a signature over it, so that whoever carries the file
# across the gap can check, before `docker load`, that it is the one that was
# made here (deploy/verify-images.sh).
#
#     deploy/save-images.sh <directory>                 # save, checksum, sign if a key is given
#     deploy/save-images.sh --require-signature <directory>
#     deploy/save-images.sh --sign-only <directory>     # sign what an earlier run saved
#
# It writes into <directory>:
#
#   riftscope-images.tar.gz   the api, web and database images (docker save)
#   IMAGES                    each image's name and the SHA-256 of the list
#                             of its layers, which is the same on every host
#                             (an image's id is not: Docker's two image
#                             stores name one image differently)
#   SHA256SUMS                the SHA-256 of the two files above
#   SHA256SUMS.sig            an Ed25519 signature of SHA256SUMS, where a key
#                             was given
#
# The key: RS_RELEASE_SIGNING_KEY names a file that holds an Ed25519 private
# key (PEM). It is the vendor's, and it never belongs on the host that runs
# RiftScope. Without it the files are written unsigned and the script says
# so; with --require-signature that is an error (status 3) and no SHA256SUMS
# is left behind, so that an unsigned set cannot be taken for a release.
# --sign-only signs a set that was saved elsewhere, for a key that is kept
# off the machine that builds.
#
# The images: RS_API_IMAGE and RS_WEB_IMAGE (riftscope/api:offline and
# riftscope/web:offline, as deploy/docker-compose.offline.yml builds them).
# The database image is pulled by digest (RS_DB_IMAGE) and saved under the
# tag the offline stack names: a loaded image has no digest to be asked for.
set -eu

API_IMAGE=${RS_API_IMAGE:-riftscope/api:offline}
WEB_IMAGE=${RS_WEB_IMAGE:-riftscope/web:offline}
DB_IMAGE=${RS_DB_IMAGE:-postgres:16@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a}
DB_TAG=postgres:16
DOCKER=${RS_DOCKER:-docker}
TARBALL=riftscope-images.tar.gz

mode=save
require=no
out=
for arg in "$@"; do
    case "$arg" in
    --require-signature) require=yes ;;
    --sign-only) mode=sign ;;
    -*)
        echo "usage: deploy/save-images.sh [--require-signature | --sign-only] <directory>" >&2
        exit 2
        ;;
    *) out=$arg ;;
    esac
done
if [ -z "$out" ]; then
    echo "usage: deploy/save-images.sh [--require-signature | --sign-only] <directory>" >&2
    exit 2
fi

key=${RS_RELEASE_SIGNING_KEY:-}
if [ -n "$key" ] && [ ! -r "$key" ]; then
    echo "RS_RELEASE_SIGNING_KEY names a file that cannot be read: $key" >&2
    exit 2
fi
if [ -z "$key" ] && { [ "$require" = yes ] || [ "$mode" = sign ]; }; then
    echo "No signing key: set RS_RELEASE_SIGNING_KEY to the file that holds the vendor's Ed25519 private key." >&2
    exit 3
fi

sign() {
    # Ed25519 signs the message itself (-rawin), not a digest of it.
    openssl pkeyutl -sign -inkey "$key" -rawin -in "$out/SHA256SUMS" -out "$out/SHA256SUMS.sig"
    id=$(openssl pkey -in "$key" -pubout -outform PEM | sha256sum | cut -c1-16)
    echo "Signed with the key $id. Give the public half to whoever will verify, by another way than this directory."
}

if [ "$mode" = sign ]; then
    if [ ! -f "$out/SHA256SUMS" ]; then
        echo "$out holds no SHA256SUMS: nothing to sign" >&2
        exit 2
    fi
    (cd "$out" && sha256sum -c SHA256SUMS >/dev/null) || {
        echo "The files in $out are not the ones SHA256SUMS names: not signed." >&2
        exit 1
    }
    sign
    exit 0
fi

mkdir -p "$out"
rm -f "$out/SHA256SUMS" "$out/SHA256SUMS.sig" "$out/IMAGES" "$out/$TARBALL"

$DOCKER pull "$DB_IMAGE"
$DOCKER tag "$DB_IMAGE" "$DB_TAG"

for image in "$API_IMAGE" "$WEB_IMAGE" "$DB_TAG"; do
    # One line per layer: the digest of its content. deploy/verify-images.sh
    # asks the host that loaded the file the same question.
    layers=$($DOCKER image inspect --format '{{range .RootFS.Layers}}{{println .}}{{end}}' "$image") || {
        echo "No image $image here. Build the stack first: docker compose -f deploy/docker-compose.offline.yml build" >&2
        exit 1
    }
    echo "$image sha256:$(printf '%s\n' "$layers" | sha256sum | cut -d' ' -f1)" >>"$out/IMAGES"
done

$DOCKER save "$API_IMAGE" "$WEB_IMAGE" "$DB_TAG" | gzip >"$out/$TARBALL"
# A pipe ends as its last command does: a save that failed leaves a short file.
gzip -t "$out/$TARBALL"

(cd "$out" && sha256sum "$TARBALL" IMAGES >SHA256SUMS)
echo "Saved to $out:"
cat "$out/SHA256SUMS"

if [ -n "$key" ]; then
    sign
else
    echo "NOT SIGNED: no RS_RELEASE_SIGNING_KEY. The checksums show that a copy is whole; they do not show who made it."
fi

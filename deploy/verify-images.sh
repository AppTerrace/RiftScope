#!/bin/sh
# Check the image file of an air-gapped installation before it is loaded:
# that it is signed by the vendor's key, and that it is the file the
# signature is about.
#
#     deploy/verify-images.sh <directory> <vendor-public-key.pem>
#     docker load < <directory>/riftscope-images.tar.gz
#     deploy/verify-images.sh --loaded <directory> <vendor-public-key.pem>
#
# <directory> holds what deploy/save-images.sh wrote: riftscope-images.tar.gz,
# IMAGES, SHA256SUMS and SHA256SUMS.sig. The public key must reach you by
# another way than the directory: a key that travels beside the file proves
# nothing, since whoever changed the file could have changed both. The script
# prints the key's identifier; compare it with the one the vendor publishes.
#
# Ends 0 only when the signature is the key's and both files match their
# checksums. --loaded checks in addition, after `docker load`, that the
# images now on this host under those names have the layers the signed list
# names: every file in them. It does not compare an image's settings (its
# entrypoint and environment); those came from the file that was verified.
#
# It needs sha256sum and OpenSSL 3 or later (Ed25519 with -rawin), and for
# --loaded, docker. Nothing is sent anywhere.
set -eu

DOCKER=${RS_DOCKER:-docker}
TARBALL=riftscope-images.tar.gz

loaded=no
dir=
pub=
for arg in "$@"; do
    case "$arg" in
    --loaded) loaded=yes ;;
    -*)
        echo "usage: deploy/verify-images.sh [--loaded] <directory> <vendor-public-key.pem>" >&2
        exit 2
        ;;
    *) if [ -z "$dir" ]; then dir=$arg; else pub=$arg; fi ;;
    esac
done
if [ -z "$dir" ] || [ -z "$pub" ]; then
    echo "usage: deploy/verify-images.sh [--loaded] <directory> <vendor-public-key.pem>" >&2
    exit 2
fi

fail() {
    echo "NOT VERIFIED: $*" >&2
    echo "Do not load $dir/$TARBALL." >&2
    exit 1
}

# The file itself was verified; what this host runs under those names is
# something else.
not_loaded() {
    echo "NOT THE VERIFIED IMAGES: $*" >&2
    echo "Load $dir/$TARBALL (docker load), then run this again before starting the stack." >&2
    exit 1
}

[ -r "$pub" ] || fail "the public key file cannot be read: $pub"
for name in SHA256SUMS SHA256SUMS.sig IMAGES "$TARBALL"; do
    [ -f "$dir/$name" ] || fail "$dir holds no $name"
done
if grep -q "PRIVATE KEY" "$pub"; then
    fail "$pub is a private key. A private key has no place on this host; ask the vendor for the public key."
fi

# 1. The signature is this key's, over this checksum file.
openssl pkeyutl -verify -pubin -inkey "$pub" -rawin \
    -in "$dir/SHA256SUMS" -sigfile "$dir/SHA256SUMS.sig" >/dev/null 2>&1 ||
    fail "SHA256SUMS is not signed by this key, or was changed after it was signed"

# 2. The checksum file names both files, and nothing else decides.
for name in "$TARBALL" IMAGES; do
    [ "$(grep -c "  $name\$" "$dir/SHA256SUMS")" = 1 ] ||
        fail "SHA256SUMS does not name $name exactly once"
done
[ "$(wc -l <"$dir/SHA256SUMS")" -eq 2 ] || fail "SHA256SUMS names more than the two files"

# 3. The files are the ones it names.
(cd "$dir" && sha256sum -c SHA256SUMS >/dev/null 2>&1) ||
    fail "a file does not match its checksum: $(cd "$dir" && sha256sum -c SHA256SUMS 2>/dev/null | grep -v ': OK$' | tr '\n' ' ')"

id=$(openssl pkey -pubin -in "$pub" -outform PEM | sha256sum | cut -c1-16)
echo "Verified: $dir/$TARBALL is signed by the key $id and is whole."
echo "Compare $id with the identifier the vendor publishes for its key."

if [ "$loaded" = yes ]; then
    while read -r image want; do
        # The list of an image's layers, by the digest of each one's content:
        # the same on every host, where an image's id is not.
        layers=$($DOCKER image inspect --format '{{range .RootFS.Layers}}{{println .}}{{end}}' "$image" 2>/dev/null) ||
            not_loaded "the image $image is not on this host"
        have="sha256:$(printf '%s\n' "$layers" | sha256sum | cut -d' ' -f1)"
        [ "$have" = "$want" ] || not_loaded "the image $image on this host is not the one the signed list names (its layers are $have, the list has $want)"
        echo "Loaded: $image has the layers the signed list names."
    done <"$dir/IMAGES"
fi

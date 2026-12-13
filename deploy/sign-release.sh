#!/bin/sh
# Make one signed set of the files that describe a release: which images it
# is, by the digest the registry holds them under, and what they are made of.
#
#     deploy/sign-release.sh <directory>                 # checksum, sign if a key is given
#     deploy/sign-release.sh --require-signature <directory>
#     deploy/sign-release.sh --sign-only <directory>     # sign what an earlier run prepared
#
# <directory> holds, before this runs:
#
#   RELEASE          four kinds of line, written by the release job:
#                      riftscope <version>
#                      commit <the commit the tag names>
#                      image <name>:<version> sha256:<digest as pushed>   (one per image)
#   *.cdx.json       CycloneDX 1.7 files: the API's and the web app's
#                    packages from their lock files (tools/sbom.py), and what
#                    each image holds (deploy/image-scan.sh --sbom)
#
# It writes:
#
#   SHA256SUMS       the SHA-256 of every file above
#   SHA256SUMS.sig   an Ed25519 signature of SHA256SUMS, where a key was given
#
# The key is the one that signs the image file of an installation without a
# network (deploy/save-images.sh): RS_RELEASE_SIGNING_KEY names a file that
# holds the vendor's Ed25519 private key (PEM). Without it the checksums are
# written unsigned and the script says so; with --require-signature that is
# an error (status 3) and no SHA256SUMS is left behind. --sign-only signs a
# set prepared elsewhere, for a key kept off the machine that builds; it
# refuses a set whose files no longer match their checksums.
#
# deploy/verify-release.sh is the other half.
set -eu

mode=prepare
require=no
out=
for arg in "$@"; do
    case "$arg" in
    --require-signature) require=yes ;;
    --sign-only) mode=sign ;;
    -*)
        echo "usage: deploy/sign-release.sh [--require-signature | --sign-only] <directory>" >&2
        exit 2
        ;;
    *) out=$arg ;;
    esac
done
if [ -z "$out" ] || [ ! -d "$out" ]; then
    echo "usage: deploy/sign-release.sh [--require-signature | --sign-only] <directory>" >&2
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

rm -f "$out/SHA256SUMS" "$out/SHA256SUMS.sig"

# What is signed says which release it is: a RELEASE file of the lines above
# and nothing else, with at least one image named by a whole digest.
[ -f "$out/RELEASE" ] || {
    echo "$out holds no RELEASE file" >&2
    exit 1
}
if grep -Evq '^(riftscope [0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*|commit [0-9a-f]{40}|image [a-z0-9./_-]+:[0-9A-Za-z._+-]+ sha256:[0-9a-f]{64})$' "$out/RELEASE"; then
    echo "$out/RELEASE has a line that is none of: riftscope <version>, commit <40 hex>, image <name>:<tag> sha256:<64 hex>" >&2
    exit 1
fi
for kind in riftscope commit image; do
    grep -q "^$kind " "$out/RELEASE" || {
        echo "$out/RELEASE has no '$kind' line" >&2
        exit 1
    }
done
ls "$out"/*.cdx.json >/dev/null 2>&1 || {
    echo "$out holds no CycloneDX file (*.cdx.json)" >&2
    exit 1
}
# Plain files only, by plain names: the checksum file has one line for each.
for path in "$out"/* "$out"/.[!.]*; do
    [ -e "$path" ] || continue
    name=${path##*/}
    if [ ! -f "$path" ] || [ -L "$path" ] || ! printf '%s' "$name" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]*$'; then
        echo "$out holds something that is not a plain file with a plain name: $name" >&2
        exit 1
    fi
done

# The names are read before SHA256SUMS exists, so it does not list itself.
(cd "$out" && LC_ALL=C sha256sum -- * >SHA256SUMS)
echo "The release files in $out:"
cat "$out/SHA256SUMS"

if [ -n "$key" ]; then
    sign
else
    echo "NOT SIGNED: no RS_RELEASE_SIGNING_KEY. The checksums show that a copy is whole; they do not show who made it."
fi

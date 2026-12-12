#!/bin/sh
# Check the files that describe a release before trusting anything they say:
# that they are signed by the vendor's key, and that they are the files the
# signature is about. Then they say which images the release is.
#
#     deploy/verify-release.sh <directory> <vendor-public-key.pem>
#
# <directory> holds what deploy/sign-release.sh wrote: RELEASE, the CycloneDX
# files (*.cdx.json), SHA256SUMS and SHA256SUMS.sig. They are attached to the
# release's tag on GitHub, and travel beside the image file of an
# installation without a network. The public key must reach you by another
# way than the directory: a key that travels beside the files proves
# nothing, since whoever changed one could have changed both. The script
# prints the key's identifier; compare it with the one the vendor publishes.
#
# Ends 0 only when the signature is the key's, SHA256SUMS names every file in
# the directory and nothing that is not there, and every file matches.
# Anything else prints "NOT VERIFIED".
#
# What a verified RELEASE gives you is each image's digest. An image pulled
# by that digest is the released one, because a registry cannot answer a
# digest with other content without the pull failing:
#
#     docker pull ghcr.io/<owner>/riftscope-api@sha256:<digest from RELEASE>
#
# The digest names the image together with the build record and package
# list attached to it at build (docker buildx imagetools inspect shows
# them). An image pulled by its version alone is whatever the registry
# holds under that name today.
#
# It needs sha256sum and OpenSSL 3 or later (Ed25519 with -rawin). Nothing
# is sent anywhere.
set -eu

dir=
pub=
for arg in "$@"; do
    case "$arg" in
    -*)
        echo "usage: deploy/verify-release.sh <directory> <vendor-public-key.pem>" >&2
        exit 2
        ;;
    *) if [ -z "$dir" ]; then dir=$arg; else pub=$arg; fi ;;
    esac
done
if [ -z "$dir" ] || [ -z "$pub" ]; then
    echo "usage: deploy/verify-release.sh <directory> <vendor-public-key.pem>" >&2
    exit 2
fi

fail() {
    echo "NOT VERIFIED: $*" >&2
    echo "Do not rely on anything in $dir." >&2
    exit 1
}

[ -r "$pub" ] || fail "the public key file cannot be read: $pub"
for name in SHA256SUMS SHA256SUMS.sig RELEASE; do
    [ -f "$dir/$name" ] || fail "$dir holds no $name"
done
if grep -q "PRIVATE KEY" "$pub"; then
    fail "$pub is a private key. A private key has no place here; ask the vendor for the public key."
fi

# 1. The signature is this key's, over this checksum file.
openssl pkeyutl -verify -pubin -inkey "$pub" -rawin \
    -in "$dir/SHA256SUMS" -sigfile "$dir/SHA256SUMS.sig" >/dev/null 2>&1 ||
    fail "SHA256SUMS is not signed by this key, or was changed after it was signed"

# 2. The checksum file names plain files, each once, and every file here.
if grep -Evq '^[0-9a-f]{64}  [A-Za-z0-9][A-Za-z0-9._-]*$' "$dir/SHA256SUMS"; then
    fail "SHA256SUMS has a line that is not a checksum and a plain file name"
fi
[ -z "$(cut -c67- "$dir/SHA256SUMS" | sort | uniq -d)" ] || fail "SHA256SUMS names a file twice"
grep -q '  RELEASE$' "$dir/SHA256SUMS" || fail "SHA256SUMS does not name RELEASE"
for path in "$dir"/* "$dir"/.[!.]*; do
    [ -e "$path" ] || continue
    name=${path##*/}
    case "$name" in
    SHA256SUMS | SHA256SUMS.sig) continue ;;
    esac
    cut -c67- "$dir/SHA256SUMS" | grep -Fxq -- "$name" ||
        fail "$dir holds $name, which the signed list does not name"
done

# 3. The files are the ones it names (a missing one fails here).
(cd "$dir" && sha256sum -c SHA256SUMS >/dev/null 2>&1) ||
    fail "a file is missing or does not match its checksum: $(cd "$dir" && sha256sum -c SHA256SUMS 2>/dev/null | grep -v ': OK$' | tr '\n' ' ')"

# 4. RELEASE says what the signing step would have accepted.
if grep -Evq '^(riftscope [0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.+-]*|commit [0-9a-f]{40}|image [a-z0-9./_-]+:[0-9A-Za-z._+-]+ sha256:[0-9a-f]{64})$' "$dir/RELEASE"; then
    fail "RELEASE has a line this script does not know"
fi

id=$(openssl pkey -pubin -in "$pub" -outform PEM | sha256sum | cut -c1-16)
echo "Verified: the release files in $dir are signed by the key $id and are whole."
echo "Compare $id with the identifier the vendor publishes for its key."
sed -n 's/^riftscope /Release: RiftScope /p; s/^commit /Built from commit: /p' "$dir/RELEASE"
grep '^image ' "$dir/RELEASE" | while read -r _ image digest; do
    echo "Image: ${image%:*}@$digest   (released as $image)"
done
echo "What it is made of: $(cd "$dir" && ls ./*.cdx.json 2>/dev/null | sed 's#^\./##' | tr '\n' ' ')"

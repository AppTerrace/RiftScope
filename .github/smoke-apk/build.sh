#!/bin/sh
# Build the smoke-test APK from the sources beside this script.
#
#   build.sh <out.apk>
#
# Uses the Android SDK ($ANDROID_HOME: build-tools and a platform, both on
# GitHub's Ubuntu runners) and a JDK. No Gradle, nothing downloaded: aapt2
# links the manifest and resources, javac and d8 make classes.dex. The APK is
# not signed; neither decompiler asks for a signature.
set -eu

out=${1:?usage: build.sh <out.apk>}
here=$(cd "$(dirname "$0")" && pwd)
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:?the Android SDK is needed: set ANDROID_HOME}}
tools=$(ls -d "$sdk"/build-tools/* | sort -V | tail -n 1)
# The newest released platform (android-36), not a preview beside it.
platform=$(ls -d "$sdk"/platforms/android-* | grep -E '/android-[0-9]+$' | sort -V | tail -n 1)
echo "build-tools: $tools"
echo "platform:    $platform"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/classes" "$work/dex"

"$tools/aapt2" compile --dir "$here/res" -o "$work/res.zip"
"$tools/aapt2" link -o "$work/app.apk" -I "$platform/android.jar" \
    --manifest "$here/AndroidManifest.xml" "$work/res.zip"

find "$here/src" -name '*.java' > "$work/sources"
javac --release 11 -cp "$platform/android.jar" -d "$work/classes" @"$work/sources"
# mktemp's path has no spaces in it, so the list can be split on them.
# shellcheck disable=SC2046
"$tools/d8" --lib "$platform/android.jar" --min-api 26 --output "$work/dex" \
    $(find "$work/classes" -name '*.class')

(cd "$work/dex" && zip -q "$work/app.apk" classes.dex)
cp "$work/app.apk" "$out"
unzip -l "$out"

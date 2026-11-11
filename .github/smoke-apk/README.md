# The smoke-test app

A one-activity Android app that CI builds and then decompiles inside the
`worker` container, as the image's service user (`.github/workflows/ci.yml`,
"The worker decompiles a real APK").

The API tests stand in shell scripts for jadx and apktool, and the engines
check only asks whether both are installed. Neither shows that the real tools
run in the image: they once could not, because a JVM looks for its home
directory in the passwd entry and the service user has none. This does.

- `build.sh <out.apk>` builds the APK with the Android SDK on the runner
  (aapt2, javac, d8): no Gradle, nothing downloaded, no binary in the
  repository.
- `check_decompile.py` runs `app.apk.decompile` on it, and fails unless jadx
  wrote `MainActivity.java`, apktool decoded the manifest, and the review
  picked up the WebView and the URL in the code.

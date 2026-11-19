"""Whose code is it: the app's own, or a library every app ships?

An APK is mostly libraries. A question asked of all of its code ("does it
write to the log?") is answered yes by every app, because the support
library does; asked of the app's own code it says something. Two stages ask
it: the code checks, of the classes in a DEX file, and the code review, of
the files a decompiler wrote. Both use the names here, as path prefixes
(``com/example/shop/``).
"""

from __future__ import annotations

# Packages that are libraries in every app. A class under one of these is not
# the app's own code unless the app's package says otherwise.
LIBRARY_PREFIXES = (
    "android/", "androidx/", "kotlin/", "kotlinx/", "java/", "javax/", "dalvik/",
    "com/google/", "com/android/", "com/facebook/", "com/squareup/", "com/bumptech/",
    "com/airbnb/", "com/fasterxml/", "com/microsoft/", "com/amazonaws/", "com/crashlytics/",
    "okhttp3/", "okio/", "retrofit2/", "io/reactivex/", "io/grpc/", "io/ktor/", "io/netty/",
    "io/flutter/", "io/sentry/", "io/realm/", "org/apache/", "org/json/", "org/jetbrains/",
    "org/intellij/", "org/slf4j/", "org/bouncycastle/", "org/chromium/", "org/koin/",
    "org/kodein/", "org/greenrobot/", "org/xmlpull/", "org/w3c/", "org/joda/", "org/jsoup/",
    "coil/", "coil3/", "dagger/", "javassist/", "timber/", "rx/", "bolts/", "butterknife/",
    "com/unity3d/", "com/onesignal/", "com/adjust/", "com/appsflyer/", "com/braze/",
    "com/stripe/", "com/paypal/", "com/tencent/", "com/huawei/", "com/samsung/",
    "com/github/", "com/jakewharton/", "com/swmansion/", "com/reactnativecommunity/",
    "com/segment/", "com/amplitude/", "com/mixpanel/", "com/bugsnag/", "com/nimbusds/",
    "com/auth0/", "io/jsonwebtoken/", "io/branch/", "net/sqlcipher/", "org/conscrypt/",
    "org/webrtc/", "expo/",
)  # fmt: skip


def is_library(rel: str) -> bool:
    return rel.startswith(LIBRARY_PREFIXES)


def own_prefixes(package: str, components: list[str]) -> tuple[str, ...]:
    """Directory prefixes the manifest says are the app's own: its package, and
    the packages of the components it declares (an app's code is often not
    under its application id). Code elsewhere may be the app's too.

    The app's package is its own even where it looks like a library's
    (``com.android.insecurebankv2``, ``com.google.android.apps.maps``): it is
    then taken whole, so that it does not bring the library beside it
    (``com/google/android/gms/``) with it. Without that an app so named had no
    code of its own at all. A component under a library's name is the
    library's (an ad SDK's activity), and adds nothing."""
    prefixes: list[str] = []
    for name in (package, *components):
        parts = [p for p in name.split(".") if p]
        if len(parts) < 2:
            continue
        # com.example.shop.ui.Main -> com/example/shop/ ; two segments at least.
        depth = min(len(parts) - (0 if name == package else 1), 3)
        prefix = "/".join(parts[: max(2, depth)]) + "/"
        if is_library(prefix):
            if name != package or len(parts) < 3:
                continue
            prefix = "/".join(parts) + "/"
        if prefix not in prefixes:
            prefixes.append(prefix)
    return tuple(prefixes)

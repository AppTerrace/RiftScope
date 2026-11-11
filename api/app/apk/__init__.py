"""Static analysis of Android application packages (APK).

``analyze`` reads an uploaded APK and reports what is wrong with it; see
analyzer.py for the engine and checks.py for what it looks for.
"""

from app.apk.analyzer import ApkReport, analyze
from app.apk.container import ApkError, Limits

__all__ = ["ApkError", "ApkReport", "Limits", "analyze"]

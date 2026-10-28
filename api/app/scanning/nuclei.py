"""Resolve the Nuclei templates directory and report engine availability.

Templates are never fetched at runtime (air-gapped). They come from, in order:
  1. RS_NUCLEI_TEMPLATES_DIR — a directory mounted into the container; or
  2. the active content bundle's ``nuclei_templates`` entry — a directory, or a
     .tar.gz / .tgz / .zip archive that is extracted once beside the bundle.

Everything here is local filesystem work; the engine's own traffic is separately
forced through the scope-enforced egress proxy by the runner.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import tarfile
import tempfile
import zipfile
from datetime import UTC, datetime

from app.config import get_settings
from app.offline import service as offline_service

log = logging.getLogger("riftscope.nuclei")

# A directory is a usable template set once it holds at least one template file.
_TEMPLATE_SUFFIXES = (".yaml", ".yml")
# Archive formats accepted for a direct templates upload.
UPLOAD_SUFFIXES = (".zip", ".tar.gz", ".tgz", ".tar")


def _looks_like_templates(path: str) -> bool:
    if not os.path.isdir(path):
        return False
    for _root, _dirs, files in os.walk(path):
        if any(f.endswith(_TEMPLATE_SUFFIXES) for f in files):
            return True
    return False


def _count_templates(path: str | None) -> int:
    if not path or not os.path.isdir(path):
        return 0
    n = 0
    for _root, _dirs, files in os.walk(path):
        n += sum(1 for f in files if f.endswith(_TEMPLATE_SUFFIXES))
    return n


def uploaded_dir() -> str:
    """Where a directly-uploaded templates set is extracted to."""
    return os.path.join(get_settings().offline_data_dir, "nuclei-templates-uploaded")


def _meta_path() -> str:
    return os.path.join(uploaded_dir(), ".rs-upload.json")


def _extract(archive: str, dest: str) -> None:
    if archive.endswith(".zip"):
        # ZipFile strips leading slashes and ".." components on extract.
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(dest)  # noqa: S202
    else:
        with tarfile.open(archive) as tf:
            # filter="data" blocks path traversal / unsafe members (Python 3.12+).
            tf.extractall(dest, filter="data")


def store_uploaded_archive(data: bytes, filename: str) -> dict:
    """Extract an uploaded templates archive, replacing any previous upload.
    Raises ValueError on a bad archive or one with no templates."""
    name = filename.lower()
    if not name.endswith(UPLOAD_SUFFIXES):
        raise ValueError("Upload a .zip, .tar.gz, .tgz or .tar archive of Nuclei templates")
    dest = uploaded_dir()
    if os.path.exists(dest):
        shutil.rmtree(dest)
    os.makedirs(dest, exist_ok=True)
    suffix = (
        ".zip"
        if name.endswith(".zip")
        else ".tar.gz"
        if name.endswith((".tar.gz", ".tgz"))
        else ".tar"
    )
    fd, tmp = tempfile.mkstemp(suffix=suffix)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        try:
            _extract(tmp, dest)
        except (tarfile.TarError, zipfile.BadZipFile, OSError, ValueError) as e:
            shutil.rmtree(dest, ignore_errors=True)
            raise ValueError(f"Could not extract the archive: {e}") from e
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    count = _count_templates(dest)
    if count == 0:
        shutil.rmtree(dest, ignore_errors=True)
        raise ValueError("No Nuclei templates (.yaml) were found in the archive")
    meta = {"filename": filename, "uploaded_at": datetime.now(UTC).isoformat(), "count": count}
    with open(_meta_path(), "w") as fh:
        json.dump(meta, fh)
    return meta


def clear_uploaded() -> bool:
    """Remove an uploaded templates set. Returns whether one was present."""
    dest = uploaded_dir()
    if os.path.isdir(dest):
        shutil.rmtree(dest, ignore_errors=True)
        return True
    return False


def uploaded_meta() -> dict | None:
    try:
        with open(_meta_path()) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _extract_archive(archive: str, dest: str) -> str | None:
    """Extract a (vendor-signed, already-verified) templates archive once to dest."""
    marker = os.path.join(dest, ".extracted")
    if os.path.exists(marker) and _looks_like_templates(dest):
        return dest
    try:
        os.makedirs(dest, exist_ok=True)
        if archive.endswith(".zip"):
            with zipfile.ZipFile(archive) as zf:
                zf.extractall(dest)  # noqa: S202 — vendor-signed bundle content
        else:
            with tarfile.open(archive) as tf:
                # filter="data" blocks path traversal / unsafe members (Python 3.12+).
                tf.extractall(dest, filter="data")
        with open(marker, "w") as fh:
            fh.write("ok")
    except (OSError, tarfile.TarError, zipfile.BadZipFile) as e:
        log.warning("could not extract Nuclei templates %s: %s", archive, e)
        return None
    return dest if _looks_like_templates(dest) else None


def resolve_templates_dir(db) -> str | None:
    """The Nuclei templates directory to use, or None when none is available.
    Precedence: mounted dir (ops override) > direct upload > imported bundle."""
    configured = get_settings().nuclei_templates_dir
    if configured and _looks_like_templates(configured):
        return configured

    if _looks_like_templates(uploaded_dir()):
        return uploaded_dir()

    content = offline_service.active_content_path(db, "nuclei_templates")
    if not content:
        return None
    if os.path.isdir(content):
        return content if _looks_like_templates(content) else None
    if content.endswith((".tar.gz", ".tgz", ".tar", ".zip")):
        dest = os.path.join(os.path.dirname(content), "nuclei-templates")
        return _extract_archive(content, dest)
    return None


def availability(db) -> dict:
    """Report, for the UI, whether the Nuclei engine can actually run, and from
    where its templates come."""
    from app.enums import ScanEngine
    from app.scanning.engines import ENGINES

    binary = ENGINES[ScanEngine.NUCLEI].is_available()
    resolved = resolve_templates_dir(db)
    source = None
    if resolved == get_settings().nuclei_templates_dir and resolved:
        source = "mounted"
    elif resolved == uploaded_dir():
        source = "uploaded"
    elif resolved:
        source = "bundle"
    return {
        "binary": binary,
        "templates": resolved is not None,
        "available": binary and resolved is not None,
        "source": source,
        "count": _count_templates(resolved),
        "uploaded": uploaded_meta(),
    }

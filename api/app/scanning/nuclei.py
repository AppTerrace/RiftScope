"""Resolve the Nuclei templates directory and report engine availability.

Templates are never fetched at runtime (air-gapped). They come from, in order:
  1. RS_NUCLEI_TEMPLATES_DIR — a directory mounted into the container; or
  2. the active content bundle's ``nuclei_templates`` entry — a directory, or a
     .tar.gz / .tgz / .zip archive that is extracted once beside the bundle.

Everything here is local filesystem work; the engine's own traffic is separately
forced through the scope-enforced egress proxy by the runner.
"""

from __future__ import annotations

import logging
import os
import tarfile
import zipfile

from app.config import get_settings
from app.offline import service as offline_service

log = logging.getLogger("riftscope.nuclei")

# A directory is a usable template set once it holds at least one template file.
_TEMPLATE_SUFFIXES = (".yaml", ".yml")


def _looks_like_templates(path: str) -> bool:
    if not os.path.isdir(path):
        return False
    for _root, _dirs, files in os.walk(path):
        if any(f.endswith(_TEMPLATE_SUFFIXES) for f in files):
            return True
    return False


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
    """The Nuclei templates directory to use, or None when none is available."""
    configured = get_settings().nuclei_templates_dir
    if configured and _looks_like_templates(configured):
        return configured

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
    """Report, for the UI, whether the Nuclei engine can actually run."""
    from app.enums import ScanEngine
    from app.scanning.engines import ENGINES

    binary = ENGINES[ScanEngine.NUCLEI].is_available()
    templates = resolve_templates_dir(db) is not None
    return {"binary": binary, "templates": templates, "available": binary and templates}

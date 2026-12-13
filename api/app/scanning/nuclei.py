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
import re
import shutil
import tarfile
import tempfile
import threading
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


# A line break, a tab or any other control character: no template is named
# with one, and a name that holds one says something else to whatever reads
# names a line at a time.
_CONTROL = re.compile(r"[\x00-\x1f\x7f\x85\u2028\u2029]")


def _refuse_control_characters(names: list[str]) -> None:
    for name in names:
        if _CONTROL.search(name):
            shown = _CONTROL.sub("?", name)[:120]
            raise ValueError(f"a file name in it holds a control character ({shown})")


def _extract(archive: str, dest: str) -> None:
    if archive.endswith(".zip"):
        # ZipFile strips leading slashes and ".." components on extract.
        with zipfile.ZipFile(archive) as zf:
            _refuse_control_characters(zf.namelist())
            zf.extractall(dest)  # noqa: S202
    else:
        with tarfile.open(archive) as tf:
            _refuse_control_characters(tf.getnames())
            # filter="data" blocks path traversal / unsafe members (Python 3.12+).
            tf.extractall(dest, filter="data")


def extract_archive(archive: str, dest: str) -> None:
    """Extract a templates archive into ``dest`` (an empty directory). Raises
    ValueError when it cannot be read or holds no template."""
    try:
        _extract(archive, dest)
    except (tarfile.TarError, zipfile.BadZipFile, OSError, ValueError) as e:
        raise ValueError(f"Could not extract the templates archive: {e}") from e
    if not _looks_like_templates(dest):
        raise ValueError("The templates archive holds no Nuclei template (.yaml)")


def upload_suffix(filename: str) -> str:
    """The archive suffix `_extract` keys on for an uploaded file name.
    Raises ValueError when the name is not an accepted archive type."""
    name = filename.lower()
    if not name.endswith(UPLOAD_SUFFIXES):
        raise ValueError("Upload a .zip, .tar.gz, .tgz or .tar archive of Nuclei templates")
    if name.endswith(".zip"):
        return ".zip"
    return ".tar.gz" if name.endswith((".tar.gz", ".tgz")) else ".tar"


def store_uploaded_archive(data: bytes, filename: str) -> dict:
    """Extract an uploaded templates archive, replacing any previous upload.
    Raises ValueError on a bad archive or one with no templates."""
    fd, tmp = tempfile.mkstemp(suffix=upload_suffix(filename))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return store_uploaded_archive_file(tmp, filename)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def store_uploaded_archive_file(path: str, filename: str) -> dict:
    """As store_uploaded_archive, for an archive already on disk. ``path`` must
    end with the suffix ``upload_suffix(filename)`` returns."""
    upload_suffix(filename)
    dest = uploaded_dir()
    if os.path.exists(dest):
        shutil.rmtree(dest)
    os.makedirs(dest, exist_ok=True)
    try:
        _extract(path, dest)
    except (tarfile.TarError, zipfile.BadZipFile, OSError, ValueError) as e:
        shutil.rmtree(dest, ignore_errors=True)
        raise ValueError(f"Could not extract the archive: {e}") from e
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


# Archives this process has itself extracted: archive path -> (size, mtime, dest).
_EXTRACTED: dict[str, tuple[int, int, str]] = {}
_EXTRACT_LOCK = threading.Lock()


def _remove_path(path: str) -> None:
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)


def _extract_archive(archive: str, dest: str) -> str | None:
    """Extract a (vendor-signed, already-verified) templates archive to dest.

    A directory already at dest is never trusted, whatever marker it carries: it
    could have been put there by something other than this extraction. The
    archive is extracted into a fresh directory that then replaces dest, and
    this process remembers what it extracted, so the work happens once per
    archive per process rather than on every scan."""
    try:
        st = os.stat(archive)
    except OSError as e:
        log.warning("could not read Nuclei templates %s: %s", archive, e)
        return None
    key = (st.st_size, st.st_mtime_ns, dest)
    with _EXTRACT_LOCK:
        if _EXTRACTED.get(archive) == key and _looks_like_templates(dest):
            return dest
        _EXTRACTED.pop(archive, None)
        fresh = None
        try:
            fresh = tempfile.mkdtemp(prefix=".nuclei-extract-", dir=os.path.dirname(dest) or ".")
            _extract(archive, fresh)
            _remove_path(dest)
            if not _looks_like_templates(fresh):
                shutil.rmtree(fresh, ignore_errors=True)
                return None
            os.replace(fresh, dest)
        except (OSError, tarfile.TarError, zipfile.BadZipFile, ValueError) as e:
            log.warning("could not extract Nuclei templates %s: %s", archive, e)
            if fresh:
                shutil.rmtree(fresh, ignore_errors=True)
            return None
        _EXTRACTED[archive] = key
        return dest


def _bundle_templates_dir(db) -> str | None:
    content = offline_service.active_content_path(db, "nuclei_templates")
    if not content:
        return None
    if os.path.isdir(content):
        return content if _looks_like_templates(content) else None
    if content.endswith((".tar.gz", ".tgz", ".tar", ".zip")):
        dest = os.path.join(os.path.dirname(content), "nuclei-templates")
        return _extract_archive(content, dest)
    return None


def vendor_templates(db) -> tuple[str, dict] | None:
    """The vendor's template set, as (directory, what it is): the
    ``nuclei-templates`` package, or a v1 bundle's ``nuclei_templates``,
    whichever is dated later (the package, when they are level). None when
    neither is installed."""
    from app.offline import packages

    bundle_dir = _bundle_templates_dir(db)
    bundle = offline_service.active_bundle(db) if bundle_dir else None
    from_bundle = (
        (
            bundle_dir,
            {
                "kind": "bundle",
                "version": bundle.bundle_version if bundle is not None else "",
                "released_at": bundle.bundle_date.isoformat() if bundle is not None else "",
            },
        )
        if bundle_dir
        else None
    )
    pkg = packages.active_one(db, packages.NUCLEI)
    pkg_dir = packages.file_of(pkg, packages.NUCLEI_DIR)
    if pkg is None or not pkg_dir or not _looks_like_templates(pkg_dir):
        return from_bundle
    if from_bundle is not None and bundle is not None and bundle.bundle_date > pkg.released_at:
        return from_bundle
    return pkg_dir, {
        "kind": "package",
        "version": pkg.version,
        "released_at": pkg.released_at.isoformat(),
    }


def resolve_templates_dir(db) -> str | None:
    """The Nuclei templates directory to use, or None when none is available.
    Precedence: mounted dir (ops override) > direct upload > the vendor's set
    (a definition package or an imported bundle).

    The check entries a package delivered for its templates are in step with
    the release in use from here on (app/offline/checks_package.py): a scan
    takes its templates and what describes them at the same moment. Never at
    the cost of the templates: a failure to read the entries is logged."""
    from app.offline import checks_package

    checks_package.in_step(db)
    configured = get_settings().nuclei_templates_dir
    if configured and _looks_like_templates(configured):
        return configured

    if _looks_like_templates(uploaded_dir()):
        return uploaded_dir()

    vendor = vendor_templates(db)
    return vendor[0] if vendor else None


def availability(db) -> dict:
    """Report, for the UI, whether the Nuclei engine can actually run, and from
    where its templates come."""
    from app.enums import ScanEngine
    from app.scanning.engines import ENGINES

    binary = ENGINES[ScanEngine.NUCLEI].is_available()
    resolved = resolve_templates_dir(db)
    vendor = vendor_templates(db)
    source = None
    if resolved == get_settings().nuclei_templates_dir and resolved:
        source = "mounted"
    elif resolved == uploaded_dir():
        source = "uploaded"
    elif resolved:
        source = vendor[1]["kind"] if vendor else "bundle"
    return {
        "binary": binary,
        "templates": resolved is not None,
        "available": binary and resolved is not None,
        "source": source,
        "count": _count_templates(resolved),
        "uploaded": uploaded_meta(),
        # The vendor's set (a definition package or a v1 bundle), when one is
        # installed: {kind, version, released_at, count}. An upload or a mounted
        # directory is used instead of it, so its updates then change nothing.
        "vendor": {**vendor[1], "count": _count_templates(vendor[0])} if vendor else None,
        "vendor_hidden": vendor is not None and source in ("mounted", "uploaded"),
    }

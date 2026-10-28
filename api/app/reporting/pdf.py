"""HTML -> PDF via the pre-installed Node Playwright + Chromium.

Kept as a subprocess to the known-good Node toolchain rather than adding a
Python browser install. Raises PdfUnavailable if the toolchain isn't present,
so callers can fall back or surface a clear error.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

_SCRIPT = os.path.join(os.path.dirname(__file__), "html_to_pdf.cjs")


class PdfUnavailable(RuntimeError):
    pass


def available() -> bool:
    return shutil.which("node") is not None and os.path.exists(_SCRIPT)


def html_to_pdf(html: str, timeout: float = 90.0) -> bytes:
    node = shutil.which("node")
    if node is None:
        raise PdfUnavailable("Node is not available to render a PDF")
    with tempfile.TemporaryDirectory() as d:
        html_path = os.path.join(d, "report.html")
        pdf_path = os.path.join(d, "report.pdf")
        with open(html_path, "w", encoding="utf-8") as fh:
            fh.write(html)
        try:
            subprocess.run(  # noqa: S603 — fixed argv, no shell, paths we control
                [node, _SCRIPT, html_path, pdf_path],
                check=True,
                capture_output=True,
                timeout=timeout,
            )
        except FileNotFoundError as e:
            raise PdfUnavailable("Node is not available to render a PDF") from e
        except subprocess.TimeoutExpired as e:
            raise PdfUnavailable("PDF rendering timed out") from e
        except subprocess.CalledProcessError as e:
            # The renderer puts Chromium's own error lines last; keep the tail.
            detail = (e.stderr or b"").decode(errors="replace").strip()[-1200:]
            raise PdfUnavailable(f"PDF rendering failed: {detail}") from e
        with open(pdf_path, "rb") as fh:
            return fh.read()

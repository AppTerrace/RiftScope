"""What a process of RiftScope keeps out of its own log.

The HTTP libraries log every request they send at INFO: the method, the whole
address with its query, and the status. A credential that travels in an
address — an API key in a query parameter, a login sent by GET, the secret
path of a chat webhook — would be written to the process log on every
request, in clear, while the request log, the evidence and the stored proof
all mask it.

Their loggers are therefore held to WARNING in every process, whatever level
the process itself logs at: what they say then is what went wrong, not what
was asked for.
"""

from __future__ import annotations

import logging

# ``httpx`` and ``httpcore`` are the scan's and the integrations' client;
# ``httpx2`` and ``httpcore2`` the hosted model's SDK.
HTTP_LIBRARY_LOGGERS: tuple[str, ...] = ("httpx", "httpcore", "httpx2", "httpcore2")


def quiet_http_libraries() -> None:
    """Hold the HTTP libraries' loggers to WARNING. Safe to call again; a
    logger somebody set stricter still stays as it is."""
    for name in HTTP_LIBRARY_LOGGERS:
        logger = logging.getLogger(name)
        if logger.level < logging.WARNING:  # NOTSET included
            logger.setLevel(logging.WARNING)

"""Out-of-band callbacks: a listener the target can reach, and what was heard.

Some weaknesses give nothing away in the answer to the request that triggers
them: a server that fetches an address it was handed (server-side request
forgery) answers the same whether it fetched it or not. What shows it is the
fetch arriving somewhere. This package is that somewhere:

  - :mod:`app.oast.tokens` — the address a probe carries: the listener's
    public address and a token only this installation can have made;
  - :mod:`app.oast.listener` — a small HTTP listener (``python -m app.oast``)
    that writes down each request for a token it recognises, and nothing else;
  - :mod:`app.oast.dns` — beside it, where a zone is configured, a small
    authoritative DNS responder: a lookup of a token's name is a callback
    too, and is heard from a server that resolves names and connects nowhere;
  - :mod:`app.oast.store` — the hits and what each token was for, in the
    database, where the process that runs a scan reads them;
  - :mod:`app.oast.session` — what one scan planted, and what came back;
  - :mod:`app.oast.late` — the pass that files a callback which arrived
    after its run had ended.

The listener is its own process, on an address the *targets* can reach — which
is why it is separate from the API, whose address they need not reach at all.
It serves nothing: every request is answered with the same two bytes.

Callbacks by DNS take a delegated domain (``RS_OAST_DNS_ZONE``), which an
installation inside a customer's network does not always have: without one
the listener hears requests only, as it always did.
"""

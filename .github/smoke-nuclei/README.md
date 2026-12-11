# The Nuclei smoke test

`check_nuclei.py` runs Nuclei inside the `worker` container, as the image's
service user, against a small web server it starts in the same container
(`.github/workflows/ci.yml`, "The worker runs Nuclei through the scope proxy").

The API tests (`api/tests/test_nuclei.py`, `api/tests/test_review_engines.py`)
put a program in Nuclei's place, so they show what Nuclei is given and how its
output is read, not that the options are ones the real Nuclei accepts or that
it does with them what RiftScope counts on. This does. It starts Nuclei with
RiftScope's own `NucleiEngine.run`, a library of small templates and a
scope proxy that allows the server and nothing else, and fails unless:

- every option was accepted and the run ended by itself;
- the stats lines arrived, and say Nuclei loaded both templates it was handed
  (two that send the same request, which Nuclei clusters into one);
- the GET template matched and was filed at both addresses of the targets file;
- the server saw no request of the templates that are held back — one that
  also has a tcp block, one that sends a POST, one marked intrusive, one that
  reads a payload file, one without an author — nor of the one below the
  scan's severity, nor of a second template with the id of the first (Nuclei
  loads one for an id);
- the header given in a file (`-H <file>`, which is how a scan's session is
  kept off the command line) arrived with every request, and the User-Agent
  was the one the plan names;
- every request came through the scope proxy, and it refused none;
- run the way a retest of one finding runs it (`raw`: without `-omit-raw`,
  with `-matcher-status`), it printed the request and the response with a
  match, and for a template that did not match a result with
  `"matcher-status": false` and what the target answered — which is how a
  retest tells "gone" from "the target was not answering".

Where the host allows the engine hold (`api/app/scanning/engine_hold.py`), the
check also fails unless each run above was started in a cell, and unless a
template with a `tcp:` block, run without the screen, reaches a listener
inside the cell and nothing at a listener outside it. Where the host does not
allow it, the check says so and goes on.

A failure here is about Nuclei's behaviour, not about the screen. The options
in `NucleiEngine.command` and what the screen expects Nuclei to load were
tried against Nuclei 3.11.1; this is what says so again when the pinned
version changes.

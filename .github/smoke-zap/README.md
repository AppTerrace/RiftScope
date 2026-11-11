# The ZAP smoke test

`check_zap.py` runs ZAP's passive scan inside the `worker` container, as the
image's service user, against the stack's own `web` service
(`.github/workflows/ci.yml`, "The worker runs a ZAP passive scan").

The API tests (`api/tests/test_zap.py`) put a shell script in ZAP's place, so
they show what ZAP is given and how its report is read, not that the options
and the plan are ones the real ZAP accepts. This does: it fails unless ZAP ran
its plan to the end and reported findings, sent every request through the
scope proxy to the target alone (a check for updates or a telemetry call would
show as a refusal), and kept to the request rate it was given.

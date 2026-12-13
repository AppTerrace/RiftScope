# The ZAP smoke test

`check_zap.py` runs ZAP's passive scan inside the `worker` container, as the
image's service user, against the stack's own `web` service
(`.github/workflows/ci.yml`, "The worker runs ZAP, passive and active").

The API tests (`api/tests/test_zap.py`) put a shell script in ZAP's place, so
they show what ZAP is given and how its report is read, not that the options
and the plan are ones the real ZAP accepts. This does: it fails unless ZAP ran
its plan to the end and reported findings, sent every request through the
scope proxy to the target alone (a check for updates or a telemetry call would
show as a refusal), and kept to the request rate it was given.

A second, scoped run goes to a small server the script starts in the
container, with one address that never answers. It fails unless the report
was written all the same (a job that fails must not end the plan before the
report job), the failed request is known to the run, and the header a scan's
session travels in arrived at the target — the rule that sets it is limited
to the target's origin, by a pattern that could not be tried against ZAP when
it was written.

A third run is an **active** scan of the same small server
(`api/app/scanning/zap.py`, `Active`): a page that writes a parameter back
unescaped, and a form. It fails unless ZAP accepted the plan — the
`activeScan-config` and `activeScan` jobs, and the policy that switches every
rule off but the vetted ones (`api/app/scanning/zap_rules.py`) — attacked what
it was handed (the reflected parameter is reported under its own name, the
form was sent more than once), and attacked nothing it found by itself: a
page that is only linked is never asked for, and no DELETE, PUT or TRACE
arrives. The plan's schema and the rule ids were taken from ZAP's
documentation; this run is where the image's own ZAP is asked whether it
agrees.

Where the host allows the engine hold (`api/app/scanning/engine_hold.py`), the
check also fails unless all three runs were started in a cell, whose only way
out is the scope proxy, and still did everything above. Where the host does
not allow it, the check says so and goes on.

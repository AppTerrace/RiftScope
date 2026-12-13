# 0007. The record's rate ceiling binds every sender, and processes share one clock

- Status: accepted
- Date: 2026-12-11
- Matrix rows: A3

## Context

NIST SP 800-115 names the load a test puts on a system as a cost of testing that the organization decides on beforehand.

Section 2.3:

> "Any time that a test or tester directly interacts with a system or network, the potential exists for unexpected system halts and other denial of service conditions. Organizations should determine their acceptable levels of intrusiveness when deciding which techniques to use."

Section 4.2 (Network Port and Service Identification):

> "Although port scanning can disrupt network operations by consuming bandwidth and slowing network response times, it enables an organization to ensure that its hosts are configured to run only approved network services. Scanning software should be carefully selected to minimize disruptions to operations."

Section 4.3 (Vulnerability Scanning):

> "It may also disrupt network operations by taking up bandwidth and slowing response times."

Appendix B, the Rules of Engagement template, section 5.2 (Technical Test Components):

> "Significant detail should be included on what activities will occur on the target network to ensure that all parties are aware of what is authorized and to be expected as a result of the testing."

Source: NIST SP 800-115, September 2008, https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-115.pdf. The guide gives no number. A number, where there is one, comes from the client's document.

The audit found (matrix row A3): rates of 2, 4 and 8 requests a second by intensity and a hard limit of 50; a ceiling in each target's own settings that a Lead can raise; no place for the number the client agreed to; and a clock per process, so a retest sent by the API during a scan run by a separate worker added its rate to the scan's.

## Decision

1. The authorization record (ADR 0005) has a rate ceiling: whole requests a second, set at activation or by amendment, empty for none. Like every term of the record it is changed only by a new version with its document.
2. `target_settings.load(target)` is what every sender reads. It now returns the target's own settings with the ceiling lowered to the record's. A target's own ceiling can be lower than the record's and is never higher. Planning, the scan itself, retests, the session an engine is given, a test login and the rate an external engine is told (Nuclei, ZAP) all read it, so none of them needed its own rule. `target_settings.own(target)` is what the target's settings page shows and saves.
3. A plan held down by the record says so in its notes, with the version: "Rate capped at 3 requests/second by the project's authorization on record (version 2)".
4. The running scan reads the ceiling again when it starts. A ceiling lowered by amendment after a plan was approved binds that plan.
5. Across processes the turn is taken from the database (`api/app/scanning/shared_rate.py`). A sender takes a PostgreSQL advisory lock named after the target and the host, and its process keeps the lock for the gap the ceiling asks for (four a second: a quarter of a second). With no ceiling the gap is that of the installation's hard limit, so the hard limit holds across processes too. An advisory lock was chosen over a table of clocks: it needs no schema, it is released when its connection ends (a process that dies holds nobody back), and nothing accumulates.
6. When the database cannot be asked, each process paces itself for thirty seconds and tries again, and says so once in its log. Pacing is not what keeps a scan in scope; the gate and the egress policy are, and neither depends on this.
7. A wait the target asks for (Retry-After) is kept by every process, through the same lock.

## Consequences

- Two requests to one host of one target are never closer together than the ceiling's gap, whichever process sends them. Tested with two processes (`api/tests/test_shared_rate.py`).
- Each request costs two short statements on a connection of a small pool of its own (4, up to 16). At the hard limit of 50 requests a second that is 100 statements a second.
- Not covered: an external engine sending through an HTTPS tunnel paces itself. It is told the plan's rate, under the same ceiling, and the scope proxy cannot count requests inside a tunnel. A retest sent while such an engine runs is not counted against it. Row A3 stays partial for this.
- The record accepts a ceiling up to 1,000; the installation's hard limit of 50 still applies under it.

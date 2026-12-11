# 0010. Every check declares an impact class, and a scan is held to the classes its plan carries

- Status: accepted
- Date: 2026-12-11
- Matrix rows: A5, B1c

## Context

NIST SP 800-115 leaves the level of intrusiveness to the organization, and asks that it be decided before the test.

Section 2.3:

> "Any time that a test or tester directly interacts with a system or network, the potential exists for unexpected system halts and other denial of service conditions. Organizations should determine their acceptable levels of intrusiveness when deciding which techniques to use. Excluding tests known to create denial of service conditions and other disruptions can help reduce these negative impacts."

Section 5.2 (Penetration Testing):

> "Systems may be damaged or otherwise rendered inoperable during the course of penetration testing, even though the organization benefits in knowing how a system could be rendered inoperable by an intruder. Although experienced penetration testers can mitigate this risk, it can never be fully eliminated."

Section 5.2.2 (Penetration Testing Logistics):

> "It is important to be aware that depending on an organization's policies, testers may be prohibited from using particular tools or techniques or may be limited to using them only during certain times of the day or days of the week."

Source: NIST SP 800-115, September 2008, https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-115.pdf. The guide names no classes of its own. The five below are this product's.

The audit found (matrix rows A5 and B1c): what a scan may send was decided by the HTTP method. GET, HEAD and OPTIONS were always sent; POST, PUT, PATCH and DELETE were sent by anything in a scan that held both keys of the destructive authorization. No check said what its requests can do. Which checks a default scan runs was a list in the planner, and nothing held a check to it.

The owner decided (roadmap, decision 2): safe mode is "no request that changes state, except signing the test accounts in and out". Active stays the default intensity, and GET probes that carry an injection string stay in it.

## Decision

1. There are five impact classes, from least to most: `reads`, `signs_in`, `probes`, `changes_state`, `destructive`. `api/app/scanning/impact.py` defines them. Safe mode is a scan that carries the first three and nothing else.
2. Everything that sends a request for a scan declares a class in that file: the sign-in, the crawl, each built-in check, each external engine, each destructive class, and the requests a model writes. A declaration has the class of its requests in safe mode and, where it does more in a scan that holds both keys, the class it rises to there. A test fails when a check, class or engine has no declaration.
3. A plan lists the classes it carries (`plan.impact`), worked out from what it runs. The person who approves the plan sees them in the plan's summary. `changes_state` and `destructive` are carried only by a scan that holds both keys; a plan cannot carry them otherwise, whatever it lists.
4. The run's client is told what is sending (the name the request log files requests under) and what the plan carries. It refuses, and logs as refused, a request under a class the plan does not carry. In a scan that holds both keys it still refuses a write from anything that did not declare that it writes: a check that reads is refused a POST in every scan. The sign-in machinery's requests are `signs_in` whatever check was at work when a session had to be made.
5. A check whose class the approved plan does not carry is not run, and its stage says so. This is what happens when an update raises a check's class after a plan was approved: the approval was for what the plan said.
6. Each stage of a run records its class in the plan and what was sent under each class while it ran (`Scan.timeline`; no schema change). The scan's page shows the counts. A report's method paragraph gives them for the latest scan of each target.
7. `docs/impact-classes.md` is the table written out, generated from the code. A test fails when the file and the code differ.

Two declarations depend on the plan, and the plan stores what decides them. ZAP rises to `destructive` only in a plan that says it runs ZAP's active scan (`zap_active`). The crawl is `probes`, not `reads`, in a plan that looks for parameter names (`content_discovery.param_pages`, a Thorough plan): at its end the crawl asks the pages about a list of names the site never linked.

A request's class is the class of what sent it. A request that writes (by its method, or a link named for an action) from something whose own class is lower is counted under the class it declared for a scan with both keys. Everything a check of a class that writes sends is counted under that class, its reads included: the count may overstate what was done and does not understate it.

## What was not done

- `changes_state` and `destructive` are not given separate authorizations. Both need the one destructive authorization, as before; a plan lists which of the two it carries and the client holds the run to that. A separate permission for each would be a new term of the authorization record (ADR 0005).
- The class is not stored on each row of the request log. The log has no column for it and a new column is a schema migration that was not among those approved. A row's class follows from the check it is filed under and its method; the counts are stored per stage.
- The class of a request is not learned from the target. A link that changes something when it is requested, and has no action word in its address, is requested like any page.
- An engine's requests inside an HTTPS tunnel are not seen by the scope proxy. There the engine's own configuration holds it to its class (the screened templates, ZAP's passive mode), and its requests are counted under the engine's class in the plan.
- A scan's client that no run drives (a retest, a test login, a tool) names no check: it is decided by its context as before, and counts nothing.

## Consequences

- In a scan that holds both keys, the checks that only read (`security_headers`, `page_content`, `client_scripts` and the others whose table row has a dash) no longer follow a link named for an action and can no longer send a write. Before, both keys opened that to every check of the scan.
- A plan made before plans listed their classes is run with the classes its checks declare now.
- Adding a check means adding its declaration and regenerating `docs/impact-classes.md`; the tests say so when either is missing. This is the first slice of the check registry (roadmap P1-1).

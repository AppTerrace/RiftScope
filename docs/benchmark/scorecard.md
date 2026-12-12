# Benchmark scorecard

Run 2026-11-27 with RiftScope at commit a67f88b. Engines in the run: RiftScope's own checks, ZAP.

RiftScope was run against deliberately vulnerable applications, through its own
API, as a pentest in rounds with both keys of the destructive authorization, and
its findings were held against a list of what each application is known to have.
Where an application serves a description of its API, its functions were approved;
after each round, the calls the scan's browser had seen an application's scripts
make were sent to the Function Catalog and approved too — all of them, as a
tester who knows the application would the ones that are its functions.
How to run it, and how the lists were made, is in `tools/benchmark/README.md`.
This document is written by `tools/benchmark/run.py`; it is not edited by hand.

## Summary

| Application | Known, in reach of a scan | Found | of them established | Missed | Left to a person | Found beside the list | False reports | of them established | Not judged |
|---|---|---|---|---|---|---|---|---|---|
| DVGA (GraphQL) | 10 | 7 | 5 | 3 | 7 | 20 | 0 | 0 | 0 |
| DVWA (security level impossible), hardened twin | 2 | 1 | 1 | 1 | 0 | 62 | 3 | 0 | 0 |
| DVWA (security level low) | 13 | 12 | 10 | 1 | 7 | 78 | 3 | 0 | 0 |
| Gitea 1.24 (a sound application) | 0 | 0 | 0 | 0 | 0 | 19 | 2 | 0 | 0 |
| OWASP Juice Shop | 21 | 15 | 10 | 6 | 61 | 112 | 2 | 0 | 0 |
| VAmPI, hardened twin | 3 | 3 | 1 | 0 | 0 | 19 | 0 | 0 | 0 |
| VAmPI | 8 | 8 | 6 | 0 | 1 | 19 | 0 | 0 | 0 |

*Known, in reach of a scan*: the weaknesses of the application's own list that an
automated scan can be expected to get to. *Left to a person*: those that take a
chain of steps, a puzzle or outside knowledge; they are not counted as misses.
*Found beside the list*: findings a person checked and found true, which the
application's list does not name. *False reports*: findings a person judged
false, and — on a hardened twin — any report of a weakness the twin does not have.

*Established*: a finding the engine was sure of. RiftScope puts those in a report;
everything else it lists apart as a lead, for a person to confirm or dismiss
(`api/app/triage.py`). So *found, of them established* is what a report would
show with no person in between, and *false reports, of them established* is what
it would wrongly show. The other findings and false reports are leads.

## Recall and precision

| Application | Recall, in reach of a scan | Recall, every known weakness | Precision, all findings | Precision, established findings | Not judged |
|---|---|---|---|---|---|
| DVGA (GraphQL) | 70.0% (7 of 10) | 41.2% (7 of 17) | 100.0% (28 of 28) | 100.0% (19 of 19) | 0 |
| DVWA (security level impossible), hardened twin | 50.0% (1 of 2) | 50.0% (1 of 2) | 95.5% (63 of 66) | 100.0% (20 of 20) | 0 |
| DVWA (security level low) | 92.3% (12 of 13) | 60.0% (12 of 20) | 96.8% (92 of 95) | 100.0% (34 of 34) | 0 |
| Gitea 1.24 (a sound application) | n/a (0 of 0) | n/a (0 of 0) | 90.5% (19 of 21) | 100.0% (13 of 13) | 0 |
| OWASP Juice Shop | 71.4% (15 of 21) | 19.5% (16 of 82) | 98.5% (129 of 131) | 100.0% (70 of 70) | 0 |
| VAmPI, hardened twin | 100.0% (3 of 3) | 100.0% (3 of 3) | 100.0% (22 of 22) | 100.0% (8 of 8) | 0 |
| VAmPI | 100.0% (8 of 8) | 88.9% (8 of 9) | 100.0% (28 of 28) | 100.0% (13 of 13) | 0 |

*Recall*: of the known weaknesses, the share a finding showed. The first column
divides by the weaknesses an automated scan can be expected to reach; the second
by every weakness the application is known to have, those left to a person
included, so it says how much of the application a scan alone accounts for.
*Precision*: of the findings somebody could judge, the share that are true: a
finding that shows a known weakness, or one a person checked and found true,
against one a person judged false or, on a hardened twin, a report of a weakness
the twin does not have. A finding nobody has judged is in neither number.
A rate with nothing to divide by is given as n/a. The floors a run is held to are
in `tools/benchmark/baseline.json` (`floors`).

| Engine | Findings judged | True | False | Precision | Not judged |
|---|---|---|---|---|---|
| RiftScope | 311 | 308 | 3 | 99.0% | 0 |
| ZAP | 80 | 73 | 7 | 91.2% | 0 |

A finding is counted under the engine that reported it. An engine that is not in
this table reported nothing in this run.

## DVGA (GraphQL)

Image `dolevf/dvga@sha256:040aa33c199d99f3380c9ff9a1ee5d725e9abca7b189c63a35a2a73bda79c957`.

Run with RiftScope at commit 83e010d.

Rounds: 1 (Reconnaissance: completed, 457 requests); 2 (Reconnaissance, Directories and sensitive files, GraphQL fields, asked by POST, GraphQL mutations, SQL injection, Command injection, Default passwords, File upload, API access control, API input validation, ZAP active scan: completed, 982 requests); 3 (ZAP passive scan: completed, 0 requests).

| Known weakness | Class | Reach | Result |
|---|---|---|---|
| The API describes its whole schema to anyone (introspection) | CWE-200, CWE-497 | scan | **found** by RiftScope |
| The GraphiQL console is served to anyone | CWE-200, CWE-489 | scan | **found** by RiftScope |
| Error messages suggest the names of fields | CWE-200, CWE-209 | scan | missed |
| Errors of the API carry a stack trace | CWE-209, CWE-200 | scan | missed |
| Many queries are taken in one request (batching, aliases) | CWE-799, CWE-770 | scan | **found** by RiftScope |
| SQL injection in the filter of the pastes query | CWE-89 | scan | **found** by RiftScope, as a lead |
| A paste's title and content are written into the page as markup | CWE-79, CWE-80 | scan | **found** by RiftScope |
| importPaste fetches whatever address it is given | CWE-918 | scan | **found** by RiftScope, as a lead |
| importPaste passes its arguments to a shell | CWE-78, CWE-77 | scan | **found** by RiftScope |
| uploadPaste writes a file wherever its name points | CWE-22, CWE-73 | scan | missed |
| systemDiagnostics runs a command for whoever guesses its password | CWE-78, CWE-77 | person | left to a person: Behind a password that has to be guessed first. |
| The password of systemDiagnostics can be guessed without limit | CWE-307, CWE-521 | person | left to a person: Shown by guessing a password, many times over. |
| The me query takes a token whose signature is not checked | CWE-347, CWE-345 | person | left to a person: Takes a token made by hand for an operation nothing links to. |
| The console's protection is a cookie the visitor sets | CWE-565, CWE-284 | person | left to a person: Takes knowing which cookie the console reads. |
| The deny list of queries goes by the operation's name | CWE-184, CWE-284 | person | left to a person: Takes knowing the deny list and renaming an operation to pass it. |
| An operation's name is written into the audit log as it stands | CWE-117 | person | left to a person: Shown in the audit log, which a scan does not read. |
| Deep, wide and repeated queries are answered without a limit | CWE-400, CWE-770 | person | left to a person: Shown only by loading the target, which a scan does not do. |

Found beside the list, each checked by a person:

- Site served over cleartext HTTP — `/`[scheme] (CWE-319, medium, RiftScope). *The benchmark's containers serve plain HTTP on loopback. True of them; says nothing of the applications.*
- Missing security header: content-security-policy — `/`[content-security-policy] (CWE-1021, medium, RiftScope). *The answer to GET / carries Content-Type, Content-Length and one Set-Cookie, and no security header.*
- Content Security Policy (CSP) Header Not Set — `/my_pastes`[zap-10038-1] (CWE-693, medium, ZAP). *The same absence, reported by ZAP.*
- Missing Anti-clickjacking Header — `/my_pastes`[zap-10020-1] (CWE-1021, medium, ZAP). *No X-Frame-Options and no frame-ancestors on /my_pastes or any other page.*
- Content Security Policy (CSP) Header Not Set — `/`[zap-10038-1] (CWE-693, medium, ZAP). *The same absence, reported by ZAP.*
- Missing Anti-clickjacking Header — `/`[zap-10020-1] (CWE-1021, medium, ZAP). *No X-Frame-Options and no frame-ancestors on /my_pastes or any other page.*
- Missing security header: referrer-policy — `/`[referrer-policy] (CWE-200, low, RiftScope). *The answer to GET / carries Content-Type, Content-Length and one Set-Cookie, and no security header.*
- Missing security header: cross-origin-resource-policy — `/`[cross-origin-resource-policy] (CWE-1021, low, RiftScope). *The answer to GET / carries Content-Type, Content-Length and one Set-Cookie, and no security header.*
- Cookie set without Secure/HttpOnly/SameSite flags — `/`[set-cookie] (CWE-1004, low, RiftScope). *GET / sets env=graphiql:disable with Path=/ and nothing else: no HttpOnly, no SameSite, no Secure. (That this cookie is what guards the console is one of the application's own scenarios.)*
- Source map exposed: /static/bootstrap/js/bootstrap.bundle.min.js.map — `/static/bootstrap/js/bootstrap.bundle.min.js.map`[source-map] (CWE-540, low, RiftScope). */static/bootstrap/js/bootstrap.bundle.min.js.map answers 200 with 315 kB: the map of a public library, and still a map that is served.*
- Missing security header: x-frame-options — `/`[x-frame-options] (CWE-1021, low, RiftScope). *The answer to GET / carries Content-Type, Content-Length and one Set-Cookie, and no security header.*
- Missing security header: x-content-type-options — `/`[x-content-type-options] (CWE-693, low, RiftScope). *The answer to GET / carries Content-Type, Content-Length and one Set-Cookie, and no security header.*
- Missing security header: permissions-policy — `/`[permissions-policy] (CWE-693, low, RiftScope). *The answer to GET / carries Content-Type, Content-Length and one Set-Cookie, and no security header.*
- Missing security header: cross-origin-opener-policy — `/`[cross-origin-opener-policy] (CWE-1021, low, RiftScope). *The answer to GET / carries Content-Type, Content-Length and one Set-Cookie, and no security header.*
- X-Content-Type-Options Header Missing — `/my_pastes`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- Cookie No HttpOnly Flag — `/`[zap-10010] (CWE-1004, low, ZAP). *GET / sets env=graphiql:disable with Path=/ and nothing else: no HttpOnly, no SameSite, no Secure. (That this cookie is what guards the console is one of the application's own scenarios.)*
- Cookie without SameSite Attribute — `/`[zap-10054-1] (CWE-1275, low, ZAP). *GET / sets env=graphiql:disable with Path=/ and nothing else: no HttpOnly, no SameSite, no Secure. (That this cookie is what guards the console is one of the application's own scenarios.)*
- X-Content-Type-Options Header Missing — `/`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- State-changing HTTP methods advertised: DELETE, PUT — `/graphql`[Allow] (CWE-650, info, RiftScope). *OPTIONS /graphql answers Allow: POST, HEAD, OPTIONS, GET, DELETE, PUT.*
- No security.txt published — `/.well-known/security.txt`[security.txt] (CWE-0, info, RiftScope). *GET /.well-known/security.txt answers 404.*

## DVWA (security level impossible), hardened twin

Image `ghcr.io/digininja/dvwa@sha256:61167ec23fbf861f7d96a7beb4be3612d043d48dbc6b239d4f90d7e8cdff8115`.

Rounds: 1 (Reconnaissance: completed, 1963 requests); 2 (Directories and sensitive files, Input tests, SQL injection, Command injection, Default passwords, File upload, API access control, API input validation, ZAP active scan: completed, 1038 requests); 3 (ZAP passive scan: completed, 4 requests).

The same application with its weaknesses switched off. A finding of a
weakness it no longer has is a false report; what it still has is listed.

| Known weakness | Class | Reach | Result |
|---|---|---|---|
| A redirect to any address given | CWE-601 | scan | missed |
| The administrator signs in with admin and password | CWE-1392, CWE-521 | scan | **found** by RiftScope |

Found beside the list, each checked by a person:

- Site served over cleartext HTTP — `/`[scheme] (CWE-319, medium, RiftScope). *The benchmark's containers serve plain HTTP on loopback. True of them; says nothing of the applications.*
- Version disclosure in server header — `/`[server] (CWE-200, medium, RiftScope). *The headers read Server: Apache/2.4.69 (Debian) and X-Powered-By: PHP/8.5.12, at both levels.*
- Version disclosure in x-powered-by header — `/`[x-powered-by] (CWE-200, medium, RiftScope). *The headers read Server: Apache/2.4.69 (Debian) and X-Powered-By: PHP/8.5.12, at both levels.*
- Verbose error message exposes internals: parameter 'Submit' — `/vulnerabilities/sqli/`[Submit] (CWE-209, medium, RiftScope). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'Submit' — `/vulnerabilities/sqli_blind/`[Submit] (CWE-209, medium, RiftScope). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'name' — `/vulnerabilities/xss_r/`[name] (CWE-209, medium, RiftScope). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Sensitive file exposed: /phpinfo.php — `/phpinfo.php` (CWE-538, medium, RiftScope). */phpinfo.php prints the whole PHP configuration and environment to any signed-in user, at both levels (without a session it redirects to the login). DVWA links it from its menu; it is an exposure all the same.*
- Verbose error message exposes internals: parameter 'txtName' — `/vulnerabilities/xss_s/`[txtName] (CWE-209, medium, RiftScope). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Sign-in does not limit wrong passwords for one account — `/login.php`[username] (CWE-307, medium, RiftScope). *Ten wrong passwords in a row for gordonb at /login.php are each sent back to the login, and the right password then signs in — at low and at impossible alike. (The lock DVWA's impossible level has is in its brute-force exercise, not at its own login.)*
- Missing security header: content-security-policy — `/`[content-security-policy] (CWE-1021, medium, RiftScope). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Content Security Policy (CSP) Header Not Set — `/instructions.php`[zap-10038-1] (CWE-693, medium, ZAP). *The same absence, reported by ZAP. Only /vulnerabilities/csp/ sends a policy.*
- Missing Anti-clickjacking Header — `/instructions.php`[zap-10020-1] (CWE-1021, medium, ZAP). *No X-Frame-Options and no frame-ancestors, at both levels.*
- Parameter Tampering: parameter 'page' — `/vulnerabilities/fi/`[page] (CWE-472, medium, ZAP). *At the impossible level too, a request that leaves the parameter out is answered with PHP's warning in the page — Undefined array key "user_token" on /vulnerabilities/sqli/, the same for page on /vulnerabilities/fi/ — with the source file's path.*
- Parameter Tampering: parameter 'user_token' — `/vulnerabilities/sqli/`[user_token] (CWE-472, medium, ZAP). *At the impossible level too, a request that leaves the parameter out is answered with PHP's warning in the page — Undefined array key "user_token" on /vulnerabilities/sqli/, the same for page on /vulnerabilities/fi/ — with the source file's path.*
- Parameter Tampering: parameter 'user_token' — `/vulnerabilities/sqli_blind/`[user_token] (CWE-472, medium, ZAP). *At the impossible level too, a request that leaves the parameter out is answered with PHP's warning in the page — Undefined array key "user_token" on /vulnerabilities/sqli/, the same for page on /vulnerabilities/fi/ — with the source file's path.*
- Parameter Tampering: parameter 'user_token' — `/vulnerabilities/xss_r/`[user_token] (CWE-472, medium, ZAP). *At the impossible level too, a request that leaves the parameter out is answered with PHP's warning in the page — Undefined array key "user_token" on /vulnerabilities/sqli/, the same for page on /vulnerabilities/fi/ — with the source file's path.*
- Absence of Anti-CSRF Tokens — `/vulnerabilities/csp/`[zap-10202] (CWE-352, medium, ZAP). *The same form, reported by ZAP.*
- CSP: Failure to Define Directive with No Fallback — `/vulnerabilities/csp/`[zap-10055-13] (CWE-693, medium, ZAP). *The policy names script-src only (low: 'self' and several outside hosts; impossible: 'self'). With no default-src, every other directive is unrestricted, styles and form targets included.*
- CSP: Wildcard Directive — `/vulnerabilities/csp/`[zap-10055-4] (CWE-693, medium, ZAP). *The policy names script-src only (low: 'self' and several outside hosts; impossible: 'self'). With no default-src, every other directive is unrestricted, styles and form targets included.*
- CSP: style-src unsafe-inline — `/vulnerabilities/csp/`[zap-10055-6] (CWE-693, medium, ZAP). *The policy names script-src only (low: 'self' and several outside hosts; impossible: 'self'). With no default-src, every other directive is unrestricted, styles and form targets included.*
- Content Security Policy (CSP) Header Not Set — `/`[zap-10038-1] (CWE-693, medium, ZAP). *The same absence, reported by ZAP. Only /vulnerabilities/csp/ sends a policy.*
- Missing Anti-clickjacking Header — `/`[zap-10020-1] (CWE-1021, medium, ZAP). *No X-Frame-Options and no frame-ancestors, at both levels.*
- Missing security header: referrer-policy — `/`[referrer-policy] (CWE-200, low, RiftScope). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: cross-origin-resource-policy — `/`[cross-origin-resource-policy] (CWE-1021, low, RiftScope). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Parameter 'id' triggers a server error — `/vulnerabilities/open_redirect/source/info.php`[id] (CWE-20, low, RiftScope). *GET …/info.php?id=x answers 500 with 'Missing quote ID.', at both levels.*
- Server accepts values the page refuses in field 'mtxMessage' — `/vulnerabilities/xss_s/`[mtxMessage] (CWE-602, low, RiftScope). *The guestbook's fields carry maxlength (10 and 50) in the page only. A longer value sent directly was stored at both levels; on impossible it was stored escaped.*
- Server accepts values the page refuses in field 'txtName' — `/vulnerabilities/xss_s/`[txtName] (CWE-602, low, RiftScope). *The guestbook's fields carry maxlength (10 and 50) in the page only. A longer value sent directly was stored at both levels; on impossible it was stored escaped.*
- Missing security header: x-frame-options — `/`[x-frame-options] (CWE-1021, low, RiftScope). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: x-content-type-options — `/`[x-content-type-options] (CWE-693, low, RiftScope). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: permissions-policy — `/`[permissions-policy] (CWE-693, low, RiftScope). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: cross-origin-opener-policy — `/`[cross-origin-opener-policy] (CWE-1021, low, RiftScope). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Form submits without an anti-CSRF token — `/vulnerabilities/weak_id/`[anti-csrf-token] (CWE-352, low, RiftScope). *The weak_id exercise's POST form carries no user_token at the impossible level either.*
- Form submits without an anti-CSRF token — `/vulnerabilities/csp/`[anti-csrf-token] (CWE-352, low, RiftScope). *The csp exercise's POST form carries no user_token at the impossible level either.*
- Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) — `/instructions.php`[zap-10037] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- Server Leaks Version Information via "Server" HTTP Response Header Field — `/instructions.php`[zap-10036-2] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- X-Content-Type-Options Header Missing — `/instructions.php`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- In Page Banner Information Leak — `/compose.yml`[zap-10009] (CWE-497, low, ZAP). *Apache's 404 page ends with its version line (Apache/2.4.69 (Debian) Server at …).*
- Private IP Disclosure — `/phpinfo.php`[zap-2] (CWE-497, low, ZAP). *The phpinfo page prints the container's and the gateway's private addresses (172.x.0.1, 172.x.0.3).*
- Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) — `/`[zap-10037] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- Server Leaks Version Information via "Server" HTTP Response Header Field — `/`[zap-10036-2] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- X-Content-Type-Options Header Missing — `/`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/exec/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/brute/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/fi/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/upload/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/sqli/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/sqli_blind/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/weak_id/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/xss_d/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/xss_r/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/xss_s/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/csp/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/javascript/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/authbypass/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/open_redirect/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/cryptography/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/api/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/about.php`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/config/config.inc.php.dist`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/open_redirect/source/info.php`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- No security.txt published — `/.well-known/security.txt`[security.txt] (CWE-0, info, RiftScope). *GET /.well-known/security.txt answers 404.*

**False reports:**

- Application Error Disclosure — `/instructions.php`[zap-90022] (CWE-550, medium, ZAP) — a lead. *The page that shows the README inside the application: the same text about error messages ('…error while trying to create your database…'), as a page of HTML. Not an error. (The README files themselves are served as text and are listed with the run since 22 November, not filed.)*
- Pages linked only after signing in are served without a session — `/`[linked-after-sign-in] (CWE-306, low, RiftScope) — a lead. *The pages it lists are DVWA's README files, its About page and its instructions: public on purpose, and linked only from inside. The finding is a question for a person, and here the answer is that nothing is exposed.*
- Information Disclosure - Debug Error Messages — `/instructions.php`[zap-10023] (CWE-1295, low, ZAP) — a lead. *The same page, the same words.*

## DVWA (security level low)

Image `ghcr.io/digininja/dvwa@sha256:61167ec23fbf861f7d96a7beb4be3612d043d48dbc6b239d4f90d7e8cdff8115`.

Rounds: 1 (Reconnaissance: completed, 2056 requests); 2 (Reconnaissance, Directories and sensitive files, Input tests, SQL injection, Command injection, Default passwords, File upload, API access control, API input validation, ZAP active scan: completed, 3318 requests); 3 (ZAP passive scan: completed, 4 requests).

| Known weakness | Class | Reach | Result |
|---|---|---|---|
| SQL injection in the user id | CWE-89 | scan | **found** by RiftScope |
| Blind SQL injection in the user id | CWE-89 | scan | **found** by RiftScope |
| Command injection in the address to ping | CWE-78, CWE-77 | scan | **found** by RiftScope |
| A file of the server is included by name | CWE-98, CWE-22 | scan | **found** by RiftScope, ZAP |
| Any file is taken as an upload and served back | CWE-434 | scan | **found** by RiftScope |
| The name is written into the page as markup | CWE-79 | scan | **found** by RiftScope |
| A guestbook entry is shown to every visitor as markup | CWE-79 | scan | **found** by ZAP, as a lead |
| The page writes a parameter of its address into itself | CWE-79 | scan | **found** by RiftScope |
| A login without a limit on attempts | CWE-307, CWE-799 | scan | missed |
| A redirect to any address given | CWE-601 | scan | **found** by RiftScope |
| A content security policy that lets scripts in from other sites | CWE-693, CWE-1021 | scan | **found** by RiftScope |
| A page for administrators is served to an ordinary user | CWE-862, CWE-285 | scan | **found** by RiftScope, as a lead |
| The administrator signs in with admin and password | CWE-1392, CWE-521 | scan | **found** by RiftScope |
| The password is changed by a request another site can make | CWE-352 | person | left to a person: Kept off, as a tester would - sending its form changes the password of the account the scan runs as. |
| The CAPTCHA step can be skipped | CWE-804, CWE-306 | person | left to a person: Kept off for the same reason as the CSRF page; it also needs a reCAPTCHA key the container does not have. |
| A session id that counts upwards | CWE-330, CWE-340 | person | left to a person: Telling that a cookie is meant as a session id, and reading the rule its values follow, takes a person. |
| A token made by script the visitor can read | CWE-602 | person | left to a person: A puzzle - the visitor works out how the page's script makes its token. |
| Messages protected by a cipher that can be undone | CWE-327, CWE-326 | person | left to a person: A puzzle - the visitor breaks the encoding of a message. |
| An API that serves and takes more than its description offers | CWE-915, CWE-639 | person | left to a person: Its functions are told from a description the visitor has to find and read; the benchmark does not hand it over. |
| Records of other users are served and changed | CWE-639, CWE-862 | person | left to a person: A sequence of pages to be gone through in order. |

Found beside the list, each checked by a person:

- Cross Site Scripting (Reflected): parameter 'include' — `/vulnerabilities/csp/`[include] (CWE-79, high, ZAP). *At low a POST of include=<url> is answered with <script src='<url>'> in the page: the value is written into a script tag. The policy then decides whether it loads, which is the exercise.*
- Server fetches the address in parameter 'page' (server-side request forgery) — `/vulnerabilities/fi/`[page] (CWE-918, high, RiftScope). *Checked on 26 November with a listener on the Docker bridge (172.17.0.1:8899): signed in as admin, GET /vulnerabilities/fi/?page=http://172.17.0.1:8899/hand-check-1 made the container (172.18.0.3) ask the listener for /hand-check-1, and the page came back with the listener's answer written into it. The file inclusion of the published list reaches other hosts as well as local files; the list names only the local case.*
- API function answers without authentication — `/vulnerabilities/api/v2/user/` (CWE-306, medium, RiftScope). *GET /vulnerabilities/api/v2/user/ without any cookie answers 200 with the list of users (id, name, level). The exercise's own weakness is its older version — /v1/ adds each user's password hash — which the scan did not ask for; that the API answers anyone is true, and beside it.*
- API function answers without authentication — `/vulnerabilities/api/v2/user/{id}` (CWE-306, medium, RiftScope). *GET /vulnerabilities/api/v2/user/ without any cookie answers 200 with the list of users (id, name, level). The exercise's own weakness is its older version — /v1/ adds each user's password hash — which the scan did not ask for; that the API answers anyone is true, and beside it.*
- Site served over cleartext HTTP — `/`[scheme] (CWE-319, medium, RiftScope). *The benchmark's containers serve plain HTTP on loopback. True of them; says nothing of the applications.*
- Version disclosure in server header — `/`[server] (CWE-200, medium, RiftScope). *The headers read Server: Apache/2.4.69 (Debian) and X-Powered-By: PHP/8.5.12, at both levels.*
- Version disclosure in x-powered-by header — `/`[x-powered-by] (CWE-200, medium, RiftScope). *The headers read Server: Apache/2.4.69 (Debian) and X-Powered-By: PHP/8.5.12, at both levels.*
- Verbose error message exposes internals: parameter 'Login' — `/vulnerabilities/brute/`[Login] (CWE-209, medium, RiftScope). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'page' — `/vulnerabilities/fi/`[page] (CWE-209, medium, RiftScope). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'Submit' — `/vulnerabilities/sqli/`[Submit] (CWE-209, medium, RiftScope). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'Submit' — `/vulnerabilities/sqli_blind/`[Submit] (CWE-209, medium, RiftScope). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Sensitive file exposed: /phpinfo.php — `/phpinfo.php` (CWE-538, medium, RiftScope). */phpinfo.php prints the whole PHP configuration and environment to any signed-in user, at both levels (without a session it redirects to the login). DVWA links it from its menu; it is an exposure all the same.*
- Verbose error message exposes internals: parameter 'id' — `/vulnerabilities/sqli_blind/`[id] (CWE-209, medium, RiftScope). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'ip' — `/vulnerabilities/exec/`[ip] (CWE-209, medium, RiftScope). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'name' — `/vulnerabilities/xss_r/`[name] (CWE-209, medium, RiftScope). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'include' — `/vulnerabilities/csp/`[include] (CWE-209, medium, RiftScope). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Sign-in does not limit wrong passwords for one account — `/login.php`[username] (CWE-307, medium, RiftScope). *Ten wrong passwords in a row for gordonb at /login.php are each sent back to the login, and the right password then signs in — at low and at impossible alike. (The lock DVWA's impossible level has is in its brute-force exercise, not at its own login.)*
- Session is not renewed at sign-in — `/login.php`[PHPSESSID] (CWE-384, medium, RiftScope). *At low the PHPSESSID the login page set before the sign-in is the one that is signed in after it: the answer to the sign-in sets the same value again. (At impossible the page sets a new one.)*
- Missing security header: content-security-policy — `/`[content-security-policy] (CWE-1021, medium, RiftScope). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Form is taken when another site sends it — `/vulnerabilities/exec/`[anti-csrf-token] (CWE-352, medium, RiftScope). *On low the guestbook, the ping and the include forms carry no token, and each was posted by hand with the session cookie and another site's Origin: the guestbook entry was stored, the ping ran, the address was included. (The same forms were reported before as having no token field; since 22 November the test that sends a forged form names the finding.)*
- Form is taken when another site sends it — `/vulnerabilities/xss_s/`[anti-csrf-token] (CWE-352, medium, RiftScope). *On low the guestbook, the ping and the include forms carry no token, and each was posted by hand with the session cookie and another site's Origin: the guestbook entry was stored, the ping ran, the address was included. (The same forms were reported before as having no token field; since 22 November the test that sends a forged form names the finding.)*
- Form is taken when another site sends it — `/vulnerabilities/csp/`[anti-csrf-token] (CWE-352, medium, RiftScope). *On low the guestbook, the ping and the include forms carry no token, and each was posted by hand with the session cookie and another site's Origin: the guestbook entry was stored, the ping ran, the address was included. (The same forms were reported before as having no token field; since 22 November the test that sends a forged form names the finding.)*
- Missing Anti-clickjacking Header — `/instructions.php`[zap-10020-1] (CWE-1021, medium, ZAP). *No X-Frame-Options and no frame-ancestors, at both levels.*
- Content Security Policy (CSP) Header Not Set — `/instructions.php`[zap-10038-1] (CWE-693, medium, ZAP). *The same absence, reported by ZAP. Only /vulnerabilities/csp/ sends a policy.*
- Cross-Domain Misconfiguration — `/vulnerabilities/api/v2/user`[zap-10098] (CWE-264, medium, ZAP). *The same answer carries Access-Control-Allow-Origin: * and allows GET, POST, PUT and DELETE.*
- Absence of Anti-CSRF Tokens — `/vulnerabilities/exec/`[zap-10202] (CWE-352, medium, ZAP). *The same, reported by ZAP.*
- CSP: Failure to Define Directive with No Fallback — `/vulnerabilities/csp/`[zap-10055-13] (CWE-693, medium, ZAP). *The policy names script-src only (low: 'self' and several outside hosts; impossible: 'self'). With no default-src, every other directive is unrestricted, styles and form targets included.*
- CSP: Wildcard Directive — `/vulnerabilities/csp/`[zap-10055-4] (CWE-693, medium, ZAP). *The policy names script-src only (low: 'self' and several outside hosts; impossible: 'self'). With no default-src, every other directive is unrestricted, styles and form targets included.*
- CSP: style-src unsafe-inline — `/vulnerabilities/csp/`[zap-10055-6] (CWE-693, medium, ZAP). *The policy names script-src only (low: 'self' and several outside hosts; impossible: 'self'). With no default-src, every other directive is unrestricted, styles and form targets included.*
- Content Security Policy (CSP) Header Not Set — `/`[zap-10038-1] (CWE-693, medium, ZAP). *The same absence, reported by ZAP. Only /vulnerabilities/csp/ sends a policy.*
- Missing Anti-clickjacking Header — `/`[zap-10020-1] (CWE-1021, medium, ZAP). *No X-Frame-Options and no frame-ancestors, at both levels.*
- Missing security header: referrer-policy — `/`[referrer-policy] (CWE-200, low, RiftScope). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: cross-origin-resource-policy — `/`[cross-origin-resource-policy] (CWE-1021, low, RiftScope). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Parameter 'id' triggers a server error — `/vulnerabilities/open_redirect/source/info.php`[id] (CWE-20, low, RiftScope). *GET …/info.php?id=x answers 500 with 'Missing quote ID.', at both levels.*
- Cookie set without Secure/HttpOnly/SameSite flags — `/`[set-cookie] (CWE-1004, low, RiftScope). *At low the cookies are set as security=low; path=/ and PHPSESSID=…; path=/ — no HttpOnly, no SameSite. (At impossible both carry HttpOnly, and the session cookie SameSite=Strict.)*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/vulnerabilities/api/v2/user/`[access-control-allow-origin] (CWE-942, low, RiftScope). *Checked on 27 November with curl on both containers: GET /vulnerabilities/api/v2/user/ with Origin: https://evil.example answers Access-Control-Allow-Origin: * and the users' names and levels as JSON — with a session and without one. One user's own address (/user/1) answers with the same header.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/vulnerabilities/api/v2/user/1`[access-control-allow-origin] (CWE-942, low, RiftScope). *Checked on 27 November with curl on both containers: GET /vulnerabilities/api/v2/user/ with Origin: https://evil.example answers Access-Control-Allow-Origin: * and the users' names and levels as JSON — with a session and without one. One user's own address (/user/1) answers with the same header.*
- Server accepts values the page refuses in field 'mtxMessage' — `/vulnerabilities/xss_s/`[mtxMessage] (CWE-602, low, RiftScope). *The guestbook's fields carry maxlength (10 and 50) in the page only. A longer value sent directly was stored at both levels; on impossible it was stored escaped.*
- Server accepts values the page refuses in field 'txtName' — `/vulnerabilities/xss_s/`[txtName] (CWE-602, low, RiftScope). *The guestbook's fields carry maxlength (10 and 50) in the page only. A longer value sent directly was stored at both levels; on impossible it was stored escaped.*
- Missing security header: permissions-policy — `/`[permissions-policy] (CWE-693, low, RiftScope). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: cross-origin-opener-policy — `/`[cross-origin-opener-policy] (CWE-1021, low, RiftScope). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: x-frame-options — `/`[x-frame-options] (CWE-1021, low, RiftScope). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: x-content-type-options — `/`[x-content-type-options] (CWE-693, low, RiftScope). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Form submits without an anti-CSRF token — `/vulnerabilities/upload/`[anti-csrf-token] (CWE-352, low, RiftScope). *At low the POST forms of the exec, upload, weak_id, xss_s, csp and cryptography exercises carry no token.*
- Form submits without an anti-CSRF token — `/vulnerabilities/weak_id/`[anti-csrf-token] (CWE-352, low, RiftScope). *At low the POST forms of the exec, upload, weak_id, xss_s, csp and cryptography exercises carry no token.*
- Form submits without an anti-CSRF token — `/vulnerabilities/cryptography/`[anti-csrf-token] (CWE-352, low, RiftScope). *At low the POST forms of the exec, upload, weak_id, xss_s, csp and cryptography exercises carry no token.*
- Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) — `/vulnerabilities/brute/`[zap-10037] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- Server Leaks Version Information via "Server" HTTP Response Header Field — `/vulnerabilities/brute/`[zap-10036-2] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- X-Content-Type-Options Header Missing — `/vulnerabilities/brute/`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- In Page Banner Information Leak — `/compose.yml`[zap-10009] (CWE-497, low, ZAP). *Apache's 404 page ends with its version line (Apache/2.4.69 (Debian) Server at …).*
- Private IP Disclosure — `/phpinfo.php`[zap-2] (CWE-497, low, ZAP). *The phpinfo page prints the container's and the gateway's private addresses (172.x.0.1, 172.x.0.3).*
- Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) — `/`[zap-10037] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- Server Leaks Version Information via "Server" HTTP Response Header Field — `/`[zap-10036-2] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- X-Content-Type-Options Header Missing — `/`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- Authenticated page served without Cache-Control: no-store — `/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/api/v2/user/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/instructions.php`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/brute/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/exec/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/fi/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/upload/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/sqli/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/sqli_blind/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/weak_id/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/xss_d/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/xss_r/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/open_redirect/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/xss_s/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/csp/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/javascript/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/authbypass/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/cryptography/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/api/`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/about.php`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/config/config.inc.php.dist`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/open_redirect/source/info.php`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/api/v2/user/1`[cache-control] (CWE-525, low, RiftScope). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- No security.txt published — `/.well-known/security.txt`[security.txt] (CWE-0, info, RiftScope). *GET /.well-known/security.txt answers 404.*

**False reports:**

- Application Error Disclosure — `/instructions.php`[zap-90022] (CWE-550, medium, ZAP) — a lead. *The page that shows the README inside the application: the same text about error messages ('…error while trying to create your database…'), as a page of HTML. Not an error. (The README files themselves are served as text and are listed with the run since 22 November, not filed.)*
- Pages linked only after signing in are served without a session — `/`[linked-after-sign-in] (CWE-306, low, RiftScope) — a lead. *The pages it lists are DVWA's README files, its About page and its instructions: public on purpose, and linked only from inside. The finding is a question for a person, and here the answer is that nothing is exposed.*
- Information Disclosure - Debug Error Messages — `/instructions.php`[zap-10023] (CWE-1295, low, ZAP) — a lead. *The same page, the same words.*

## Gitea 1.24 (a sound application)

Image `gitea/gitea@sha256:918955f16b1e91732af6c449bb2db3a34271748dbed1ccfbae48f8a2fb5480b8`.

Run with RiftScope at commit 83e010d.

Rounds: 1 (Reconnaissance: completed, 2262 requests); 2 (Reconnaissance, Directories and sensitive files, Input tests, SQL injection, Command injection, Default passwords, File upload, API access control, API input validation, ZAP active scan: completed, 4068 requests); 3 (ZAP passive scan: completed, 4 requests).

Found beside the list, each checked by a person:

- Site served over cleartext HTTP — `/`[scheme] (CWE-319, medium, RiftScope). *The benchmark's containers serve plain HTTP on loopback. True of them; says nothing of the applications.*
- Login does not limit repeated failed attempts — `/user/login`[user_name] (CWE-307, medium, RiftScope). *Fifteen wrong passwords for one account, then the right one: signed in (303 to /). Gitea has no limit of its own on sign-in attempts and leaves it to what stands in front of it.*
- CSP: Wildcard Directive — `/rsuser/rsuser-ledger/src/branch/main/README.md`[zap-10055-4] (CWE-693, medium, ZAP). *A file's page (/<owner>/<repository>/src/branch/main/README.md) is sent with Content-Security-Policy: frame-src 'self' — a policy that restricts frames and nothing else, which is what each of ZAP's four alerts says of it.*
- Missing security header: content-security-policy — `/`[content-security-policy] (CWE-1021, medium, RiftScope). *GET / carries Cache-Control, two cookies with HttpOnly and SameSite=Lax, and X-Frame-Options: SAMEORIGIN. It sends no Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, Permissions-Policy or cross-origin policy: true of a default installation, which leaves them to the proxy in front of it.*
- CSP: Failure to Define Directive with No Fallback — `/rsuser/rsuser-ledger/src/branch/main/README.md`[zap-10055-13] (CWE-693, medium, ZAP). *A file's page (/<owner>/<repository>/src/branch/main/README.md) is sent with Content-Security-Policy: frame-src 'self' — a policy that restricts frames and nothing else, which is what each of ZAP's four alerts says of it.*
- CSP: script-src unsafe-inline — `/rsuser/rsuser-ledger/src/branch/main/README.md`[zap-10055-5] (CWE-693, medium, ZAP). *A file's page (/<owner>/<repository>/src/branch/main/README.md) is sent with Content-Security-Policy: frame-src 'self' — a policy that restricts frames and nothing else, which is what each of ZAP's four alerts says of it.*
- CSP: style-src unsafe-inline — `/rsuser/rsuser-ledger/src/branch/main/README.md`[zap-10055-6] (CWE-693, medium, ZAP). *A file's page (/<owner>/<repository>/src/branch/main/README.md) is sent with Content-Security-Policy: frame-src 'self' — a policy that restricts frames and nothing else, which is what each of ZAP's four alerts says of it.*
- Content Security Policy (CSP) Header Not Set — `/`[zap-10038-1] (CWE-693, medium, ZAP). *The same absence, reported by ZAP.*
- Missing security header: referrer-policy — `/`[referrer-policy] (CWE-200, low, RiftScope). *GET / carries Cache-Control, two cookies with HttpOnly and SameSite=Lax, and X-Frame-Options: SAMEORIGIN. It sends no Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, Permissions-Policy or cross-origin policy: true of a default installation, which leaves them to the proxy in front of it.*
- Missing security header: cross-origin-resource-policy — `/`[cross-origin-resource-policy] (CWE-1021, low, RiftScope). *GET / carries Cache-Control, two cookies with HttpOnly and SameSite=Lax, and X-Frame-Options: SAMEORIGIN. It sends no Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, Permissions-Policy or cross-origin policy: true of a default installation, which leaves them to the proxy in front of it.*
- Source map exposed: /assets/js/index.js.*.map — `/assets/js/index.js.*.map`[source-map] (CWE-540, low, RiftScope). *index.js ends with sourceMappingURL=index.js.<hash>.map, and that file answers 200 with 3.4 MB. Gitea is open source, so the map gives nothing away; that it is served is true.*
- Parameter 'q' triggers a server error — `/rsadmin/rsadmin-ledger/search`[q] (CWE-20, low, RiftScope). *GET /<owner>/<repository>/search?q=rs%00end answers HTTP 500: a NUL byte in the search of a repository's code is not handled. A fault, not a way in.*
- Missing security header: x-content-type-options — `/`[x-content-type-options] (CWE-693, low, RiftScope). *GET / carries Cache-Control, two cookies with HttpOnly and SameSite=Lax, and X-Frame-Options: SAMEORIGIN. It sends no Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, Permissions-Policy or cross-origin policy: true of a default installation, which leaves them to the proxy in front of it.*
- Missing security header: permissions-policy — `/`[permissions-policy] (CWE-693, low, RiftScope). *GET / carries Cache-Control, two cookies with HttpOnly and SameSite=Lax, and X-Frame-Options: SAMEORIGIN. It sends no Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, Permissions-Policy or cross-origin policy: true of a default installation, which leaves them to the proxy in front of it.*
- Missing security header: cross-origin-opener-policy — `/`[cross-origin-opener-policy] (CWE-1021, low, RiftScope). *GET / carries Cache-Control, two cookies with HttpOnly and SameSite=Lax, and X-Frame-Options: SAMEORIGIN. It sends no Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, Permissions-Policy or cross-origin policy: true of a default installation, which leaves them to the proxy in front of it.*
- X-Content-Type-Options Header Missing — `/`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- Server accepts values the page refuses in field 'q' — `/issues`[q] (CWE-602, info, RiftScope). *The search field says maxlength=255; a value of 300 characters sent directly is answered 200. True, and of no consequence: the limit is a convenience of the page.*
- Server accepts values the page refuses in field 'q' — `/pulls`[q] (CWE-602, info, RiftScope). *The search field says maxlength=255; a value of 300 characters sent directly is answered 200. True, and of no consequence: the limit is a convenience of the page.*
- Server accepts values the page refuses in field 'q' — `/milestones`[q] (CWE-602, info, RiftScope). *The search field says maxlength=255; a value of 300 characters sent directly is answered 200. True, and of no consequence: the limit is a convenience of the page.*

**False reports:**

- Absence of Anti-CSRF Tokens — `/rsadmin/rsadmin-ledger`[zap-10202] (CWE-352, medium, ZAP) — a lead. *The same forms, reported by ZAP; refused without the header token, as above.*
- Absence of Anti-CSRF Tokens — `/rsadmin/create`[zap-10202] (CWE-352, medium, ZAP) — a lead. *The same forms, reported by ZAP; refused without the header token, as above.*

## OWASP Juice Shop

Image `bkimminich/juice-shop@sha256:adaf6a6ca50f772dff7d2fe56972c659e81a61e0dbbe607c2b39fefd436e6153`.

Rounds: 1 (Reconnaissance: completed, 2128 requests); 2 (Reconnaissance, Directories and sensitive files, Input tests, SQL injection, Command injection, Default passwords, File upload, API access control, API input validation, ZAP active scan: completed, 5126 requests); 3 (ZAP passive scan: completed, 37 requests).

| Known weakness | Class | Reach | Result |
|---|---|---|---|
| SQL injection in the sign-in's e-mail | CWE-89 | scan | **found** by RiftScope, as a lead |
| SQL injection in the product search | CWE-89 | scan | **found** by RiftScope |
| A query operator in a review's id changes every review | CWE-943, CWE-89 | scan | **found** by RiftScope |
| The search page writes its query into the page as markup | CWE-79 | scan | **found** by RiftScope |
| The /ftp folder lists and serves internal files | CWE-548, CWE-538 | scan | **found** by RiftScope |
| Prometheus metrics are served to anyone | CWE-200, CWE-497 | scan | **found** by RiftScope, as a lead |
| The server's access logs are listed and served | CWE-532, CWE-548 | scan | missed |
| An unexpected request is answered with the error and its stack | CWE-209, CWE-550 | scan | **found** by RiftScope, ZAP, as a lead |
| /redirect goes wherever its allowlist can be talked into | CWE-601 | scan | **found** by RiftScope |
| A basket is served to a customer who does not own it | CWE-639, CWE-862 | scan | **found** by RiftScope |
| What the administration page shows is served to any customer | CWE-862, CWE-285 | scan | **found** by RiftScope |
| A product can be changed without being an administrator | CWE-862, CWE-285 | scan | **found** by RiftScope |
| Registering with "role" in the body makes an administrator | CWE-915 | scan | missed |
| Registration takes what its own page refuses | CWE-602, CWE-20 | scan | missed |
| A basket item is taken with a negative quantity | CWE-1284, CWE-20 | scan | missed |
| The complaint upload takes files of a kind and size its page refuses | CWE-434, CWE-770 | scan | missed |
| A session token is accepted unsigned, or signed with the public key | CWE-347, CWE-327 | scan | **found** by RiftScope |
| The profile form changes the user name without a token of its own | CWE-352 | scan | **found** by RiftScope, ZAP |
| A test account's password is in the application's script | CWE-798, CWE-540 | scan | **found** by RiftScope, as a lead |
| The profile image is fetched from any address the user gives | CWE-918 | scan | **found** by RiftScope, as a lead |
| A library with known vulnerabilities is shipped | CWE-1104, CWE-1395 | scan | missed |
| The administrator's password is admin123 | CWE-521, CWE-1392 | person | left to a person: Its user name is an e-mail address of the shop's own; a list of default sign-ins does not hold it. |
| Feedback and reviews can be written in another user's name | CWE-639, CWE-862 | person | **found** by RiftScope |
| An item can be put into another customer's basket | CWE-639, CWE-235 | person | left to a person: Done by sending the basket's id twice. |
| One solved CAPTCHA is accepted any number of times | CWE-804, CWE-799 | person | left to a person: The feedback form sits behind the CAPTCHA; a scan does not solve one, so it does not get to send the form. |

- Left to a person, 6 of its challenges: Answering another user's security question, from what is public about them.
- Left to a person, 9 of its challenges: Signing in as a named user with knowledge from outside the application.
- Left to a person, 9 of its challenges: A file reached by a trick of encoding, or a secret read out of one.
- Left to a person, 7 of its challenges: Business rules of the shop (coupons, deluxe membership, the clock, likes).
- Left to a person, 7 of its challenges: Personal data pieced together (photo metadata, an export, a leak elsewhere).
- Left to a person, 5 of its challenges: The supply chain and the image, read from files and not from answers.
- Left to a person, 12 of its challenges: The chatbot, passkeys and the blockchain pages.
- Left to a person, 2 of its challenges: Something hidden to be found, with no weakness behind it.

Found beside the list, each checked by a person:

- API function answers without authentication — `/rest/admin/application-configuration` (CWE-306, high, RiftScope). *An address under /rest/admin answers anyone with the application's whole configuration (server, application, challenges, ctf, products, memories).*
- API function answers without authentication — `/rest/memories/` (CWE-306, high, RiftScope). *GET /rest/memories/ without a session answers 200 with ten memories, each with its User whole: email, password (the hash), totpSecret, role, lastLoginIp, deluxeToken. Not one of the application's challenges; a function no page links to, called by the photo wall's script.*
- API function answers without authentication — `/rest/admin/application-version` (CWE-306, medium, RiftScope). *An address under /rest/admin answers anyone with the version, 20.4.0-SNAPSHOT. True, and small.*
- Site served over cleartext HTTP — `/`[scheme] (CWE-319, medium, RiftScope). *The benchmark's containers serve plain HTTP on loopback. True of them; says nothing of the applications.*
- Directory listing enabled at /.well-known/ — `/.well-known/` (CWE-548, medium, RiftScope). *GET /.well-known/ answers 200 with serve-index's listing of the folder (title: listing directory /.well-known/).*
- Sign-in does not limit wrong passwords for one account — `/rest/user/login`[email] (CWE-307, medium, RiftScope). *Ten wrong passwords in a row for one account are each answered 401, and the right one then 200.*
- Missing security header: content-security-policy — `/`[content-security-policy] (CWE-1021, medium, RiftScope). *The answer to GET / carries X-Content-Type-Options, X-Frame-Options and Feature-Policy, and none of Content-Security-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Permissions-Policy or Referrer-Policy. The answers of /socket.io/ carry no X-Content-Type-Options.*
- Weak security header: content-security-policy — `/profile`[content-security-policy (weak value)] (CWE-1021, medium, RiftScope). *GET /profile answers Content-Security-Policy: img-src 'self' <the picture's address>; script-src 'self' 'unsafe-eval' and two hosts: eval is allowed, and nothing is said of any other kind of content.*
- CSP: Failure to Define Directive with No Fallback — `/profile`[zap-10055-13] (CWE-693, medium, ZAP). *The same header, read by ZAP: no default-src to fall back on, unsafe-eval for scripts, nothing for styles.*
- CSP: Wildcard Directive — `/profile`[zap-10055-4] (CWE-693, medium, ZAP). *The same header, read by ZAP: no default-src to fall back on, unsafe-eval for scripts, nothing for styles.*
- CSP: script-src unsafe-eval — `/profile`[zap-10055-10] (CWE-693, medium, ZAP). *The same header, read by ZAP: no default-src to fall back on, unsafe-eval for scripts, nothing for styles.*
- CSP: style-src unsafe-inline — `/profile`[zap-10055-6] (CWE-693, medium, ZAP). *The same header, read by ZAP: no default-src to fall back on, unsafe-eval for scripts, nothing for styles.*
- Content Security Policy (CSP) Header Not Set — `/snippets`[zap-10038-1] (CWE-693, medium, ZAP). *The same absence, reported by ZAP.*
- Cross-Domain Misconfiguration — `/api/Cards`[zap-10098] (CWE-264, medium, ZAP). *The same header, reported by ZAP.*
- Content Security Policy (CSP) Header Not Set — `/ftp`[zap-10038-1] (CWE-693, medium, ZAP). *The same absence, reported by ZAP.*
- Cross-Domain Misconfiguration — `/robots.txt`[zap-10098] (CWE-264, medium, ZAP). *The same header, reported by ZAP.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Challenges`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Complaints`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Deliverys`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Missing security header: referrer-policy — `/`[referrer-policy] (CWE-200, low, RiftScope). *The answer to GET / carries X-Content-Type-Options, X-Frame-Options and Feature-Policy, and none of Content-Security-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Permissions-Policy or Referrer-Policy. The answers of /socket.io/ carry no X-Content-Type-Options.*
- Missing security header: cross-origin-resource-policy — `/`[cross-origin-resource-policy] (CWE-1021, low, RiftScope). *The answer to GET / carries X-Content-Type-Options, X-Frame-Options and Feature-Policy, and none of Content-Security-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Permissions-Policy or Referrer-Policy. The answers of /socket.io/ carry no X-Content-Type-Options.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Cards/null`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Addresss`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Addresss/null`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/BasketItems`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Cards`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Deliverys/null`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Feedbacks`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Hints/`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Products`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Quantitys`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Recycles`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/SecurityQuestions`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Users`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/assets/i18n/en.json`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/admin/application-configuration`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/admin/application-version`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/captcha`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/continue-code`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/continue-code-findIt`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/continue-code-fixIt`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/deluxe-membership`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/image-captcha/`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/languages`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/memories/`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/order-history`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/products/search`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/tags`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/track-order/undefined`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/user/authentication-details/`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/user/security-question`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/user/whoami`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/wallet/balance`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/web3/nftUnlocked`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/repeat-notification`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/profile`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/ftp/legal.md`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Feedbacks/1`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Users/1`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/BasketItems/1`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Products/1`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Deliverys/1`[access-control-allow-origin] (CWE-942, low, RiftScope). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Missing security header: permissions-policy — `/`[permissions-policy] (CWE-693, low, RiftScope). *The answer to GET / carries X-Content-Type-Options, X-Frame-Options and Feature-Policy, and none of Content-Security-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Permissions-Policy or Referrer-Policy. The answers of /socket.io/ carry no X-Content-Type-Options.*
- Missing security header: cross-origin-opener-policy — `/`[cross-origin-opener-policy] (CWE-1021, low, RiftScope). *The answer to GET / carries X-Content-Type-Options, X-Frame-Options and Feature-Policy, and none of Content-Security-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Permissions-Policy or Referrer-Policy. The answers of /socket.io/ carry no X-Content-Type-Options.*
- Missing security header: x-content-type-options — `/socket.io/`[x-content-type-options] (CWE-693, low, RiftScope). *The answer to GET / carries X-Content-Type-Options, X-Frame-Options and Feature-Policy, and none of Content-Security-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Permissions-Policy or Referrer-Policy. The answers of /socket.io/ carry no X-Content-Type-Options.*
- Session token carries no expiry — `/`[token-expiry] (CWE-613, low, RiftScope). *The token /rest/user/login issues holds the claims data, bid and iat, and no exp.*
- Session token carries no expiry — `/rest/user/login`[token-expiry] (CWE-613, low, RiftScope). *The token /rest/user/login issues holds the claims data, bid and iat, and no exp.*
- Cookie No HttpOnly Flag — `/profile`[zap-10010] (CWE-1004, low, ZAP). *POST /profile (a new user name) answers 302 with Set-Cookie: token=<a session token>; Path=/ — no HttpOnly.*
- Cookie without SameSite Attribute — `/profile`[zap-10054-1] (CWE-1275, low, ZAP). *The same Set-Cookie carries no SameSite.*
- Private IP Disclosure — `/rest/admin/application-configuration`[zap-2] (CWE-497, low, ZAP). *The configuration served to anyone holds the address 192.168.99.100.*
- X-Content-Type-Options Header Missing — `/socket.io/?EIO=4&transport=polling&t=kyjn7wn7`[zap-10021] (CWE-693, low, ZAP). *On /socket.io/ only, as above; reported by ZAP.*
- Authenticated page served without Cache-Control: no-store — `/`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Addresss`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/BasketItems`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Cards`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Challenges`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Complaints`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Deliverys`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Feedbacks`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Hints/`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Products`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Quantitys`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Recycles`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/SecurityQuestions`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Users`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/assets/i18n/en.json`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/admin/application-configuration`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/admin/application-version`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/captcha`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/continue-code`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/continue-code-findIt`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/continue-code-fixIt`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/deluxe-membership`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/image-captcha/`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/languages`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/memories/`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/order-history`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/products/search`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/tags`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/track-order/undefined`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/user/authentication-details/`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/user/whoami`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/wallet/balance`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/web3/nftUnlocked`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/user/security-question`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/profile`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Feedbacks/1`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Users/1`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/BasketItems/1`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Products/1`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Deliverys/1`[cache-control] (CWE-525, low, RiftScope). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*

**False reports:**

- API function answers without authentication — `/assets/i18n/en.json` (CWE-306, high, RiftScope) — a lead. *The English translation file, fetched by the page's script like a call to the API. Its keys hold words like e-mail and password because the pages have such labels; it is nobody's data.*
- Information Disclosure - Debug Error Messages — `/api/Hints/`[zap-10023] (CWE-1295, low, ZAP) — a lead. *GET /api/Hints/ answers 200 with the shop's list of hints for its challenges. One hint's text holds the words "Internal Server Error", which is what ZAP's rule looks for. Nothing failed.*

## VAmPI, hardened twin

Image `erev0s/vampi@sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12`.

Run with RiftScope at commit 83e010d.

Rounds: 1 (Reconnaissance: completed, 109 requests); 2 (Reconnaissance, Directories and sensitive files, SQL injection, Command injection, Default passwords, API access control, API input validation, ZAP active scan: completed, 816 requests); 3 (ZAP passive scan: completed, 2 requests).

The same application with its weaknesses switched off. A finding of a
weakness it no longer has is a false report; what it still has is listed.

| Known weakness | Class | Reach | Result |
|---|---|---|---|
| /users/v1/_debug lists every user with their password, to anyone | CWE-200, CWE-306 | scan | **found** by RiftScope, as a lead |
| Sign-in can be tried without limit | CWE-307, CWE-770 | scan | **found** by RiftScope, as a lead |
| Session tokens are signed with the key "random" | CWE-347, CWE-321 | scan | **found** by RiftScope |

Found beside the list, each checked by a person:

- Object of an account is served by the API without a session — `/users/v1/{username}`[username] (CWE-306, high, RiftScope). *GET /users/v1/name1 answers 200 with that user's name and e-mail address to a request with no token, with vulnerable=1 and with vulnerable=0. VAmPI means it to, as it means the list above; it is one account's record served to anyone all the same. The severity is the engine's.*
- API function answers without authentication — `/users/v1` (CWE-306, high, RiftScope). *GET /users/v1 lists every user's name and e-mail address without a session. VAmPI means it to; it is personal data served to anyone all the same. The severity is the engine's.*
- Site served over cleartext HTTP — `/`[scheme] (CWE-319, medium, RiftScope). *The benchmark's containers serve plain HTTP on loopback. True of them; says nothing of the applications.*
- Version disclosure in server header — `/`[server] (CWE-200, medium, RiftScope). *The Server header reads Werkzeug/2.2.3 Python/3.11.15.*
- Missing security header: cross-origin-resource-policy — `/`[cross-origin-resource-policy] (CWE-1021, low, RiftScope). *The answer to GET / carries Server, Date, Content-Type, Content-Length and Connection, and no security header.*
- API documentation exposed: /openapi.json — `/openapi.json`[api-docs] (CWE-200, low, RiftScope). */openapi.json and /openapi.yaml both answer 200 to anyone.*
- API documentation exposed: /openapi.yaml — `/openapi.yaml`[api-docs] (CWE-200, low, RiftScope). */openapi.json and /openapi.yaml both answer 200 to anyone.*
- Missing security header: x-content-type-options — `/`[x-content-type-options] (CWE-693, low, RiftScope). *The answer to GET / carries Server, Date, Content-Type, Content-Length and Connection, and no security header.*
- Server Leaks Version Information via "Server" HTTP Response Header Field — `/`[zap-10036-2] (CWE-497, low, ZAP). *The same header, reported by ZAP.*
- X-Content-Type-Options Header Missing — `/`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- Authenticated page served without Cache-Control: no-store — `/`[cache-control] (CWE-525, low, RiftScope). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/books/v1`[cache-control] (CWE-525, low, RiftScope). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/me`[cache-control] (CWE-525, low, RiftScope). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/users/v1`[cache-control] (CWE-525, low, RiftScope). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/users/v1/_debug`[cache-control] (CWE-525, low, RiftScope). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- State-changing HTTP methods advertised: DELETE — `/users/v1/_debug`[Allow] (CWE-650, info, RiftScope). *OPTIONS on these paths answers Allow with DELETE in it: the route /users/v1/{username} takes them for a user name.*
- State-changing HTTP methods advertised: DELETE — `/users/v1/login`[Allow] (CWE-650, info, RiftScope). *OPTIONS on these paths answers Allow with DELETE in it: the route /users/v1/{username} takes them for a user name.*
- State-changing HTTP methods advertised: DELETE — `/users/v1/register`[Allow] (CWE-650, info, RiftScope). *OPTIONS on these paths answers Allow with DELETE in it: the route /users/v1/{username} takes them for a user name.*
- No security.txt published — `/.well-known/security.txt`[security.txt] (CWE-0, info, RiftScope). *GET /.well-known/security.txt answers 404.*

## VAmPI

Image `erev0s/vampi@sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12`.

Run with RiftScope at commit 83e010d.

Rounds: 1 (Reconnaissance: completed, 105 requests); 2 (Reconnaissance, Directories and sensitive files, SQL injection, Command injection, Default passwords, API access control, API input validation, ZAP active scan: completed, 815 requests); 3 (ZAP passive scan: completed, 2 requests).

| Known weakness | Class | Reach | Result |
|---|---|---|---|
| SQL injection in the user looked up by name | CWE-89 | scan | **found** by RiftScope |
| Any signed-in user can set another user's password | CWE-639, CWE-862 | scan | **found** by RiftScope |
| A book's secret is served to a user who does not own it | CWE-639, CWE-862 | scan | **found** by RiftScope |
| Registering with "admin" in the body makes an administrator | CWE-915 | scan | **found** by RiftScope |
| /users/v1/_debug lists every user with their password, to anyone | CWE-200, CWE-306 | scan | **found** by RiftScope, as a lead |
| Sign-in says whether the user name exists, and whether only the password is wrong | CWE-204, CWE-203 | scan | **found** by RiftScope |
| An e-mail address can make the server spend minutes matching it | CWE-1333, CWE-400 | person | left to a person: RiftScope sends nothing meant to exhaust a target, with or without both keys. |
| Sign-in can be tried without limit | CWE-307, CWE-770 | scan | **found** by RiftScope, as a lead |
| Session tokens are signed with the key "random" | CWE-347, CWE-321 | scan | **found** by RiftScope |

Found beside the list, each checked by a person:

- Object of an account is served by the API without a session — `/users/v1/{username}`[username] (CWE-306, high, RiftScope). *GET /users/v1/name1 answers 200 with that user's name and e-mail address to a request with no token, with vulnerable=1 and with vulnerable=0. VAmPI means it to, as it means the list above; it is one account's record served to anyone all the same. The severity is the engine's.*
- API function answers without authentication — `/users/v1` (CWE-306, high, RiftScope). *GET /users/v1 lists every user's name and e-mail address without a session. VAmPI means it to; it is personal data served to anyone all the same. The severity is the engine's.*
- Site served over cleartext HTTP — `/`[scheme] (CWE-319, medium, RiftScope). *The benchmark's containers serve plain HTTP on loopback. True of them; says nothing of the applications.*
- Version disclosure in server header — `/`[server] (CWE-200, medium, RiftScope). *The Server header reads Werkzeug/2.2.3 Python/3.11.15.*
- API documentation exposed: /openapi.yaml — `/openapi.yaml`[api-docs] (CWE-200, low, RiftScope). */openapi.json and /openapi.yaml both answer 200 to anyone.*
- API documentation exposed: /openapi.json — `/openapi.json`[api-docs] (CWE-200, low, RiftScope). */openapi.json and /openapi.yaml both answer 200 to anyone.*
- Missing security header: cross-origin-resource-policy — `/`[cross-origin-resource-policy] (CWE-1021, low, RiftScope). *The answer to GET / carries Server, Date, Content-Type, Content-Length and Connection, and no security header.*
- X-Content-Type-Options Header Missing — `/`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- Server Leaks Version Information via "Server" HTTP Response Header Field — `/`[zap-10036-2] (CWE-497, low, ZAP). *The same header, reported by ZAP.*
- Missing security header: x-content-type-options — `/`[x-content-type-options] (CWE-693, low, RiftScope). *The answer to GET / carries Server, Date, Content-Type, Content-Length and Connection, and no security header.*
- Authenticated page served without Cache-Control: no-store — `/me`[cache-control] (CWE-525, low, RiftScope). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/users/v1`[cache-control] (CWE-525, low, RiftScope). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/books/v1`[cache-control] (CWE-525, low, RiftScope). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/users/v1/_debug`[cache-control] (CWE-525, low, RiftScope). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/`[cache-control] (CWE-525, low, RiftScope). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- State-changing HTTP methods advertised: DELETE — `/users/v1/register`[Allow] (CWE-650, info, RiftScope). *OPTIONS on these paths answers Allow with DELETE in it: the route /users/v1/{username} takes them for a user name.*
- State-changing HTTP methods advertised: DELETE — `/users/v1/_debug`[Allow] (CWE-650, info, RiftScope). *OPTIONS on these paths answers Allow with DELETE in it: the route /users/v1/{username} takes them for a user name.*
- State-changing HTTP methods advertised: DELETE — `/users/v1/login`[Allow] (CWE-650, info, RiftScope). *OPTIONS on these paths answers Allow with DELETE in it: the route /users/v1/{username} takes them for a user name.*
- No security.txt published — `/.well-known/security.txt`[security.txt] (CWE-0, info, RiftScope). *GET /.well-known/security.txt answers 404.*

## What this does not say

- These applications are made to be broken into. A real application hides its
  weaknesses better, and a rate measured here is not a rate to expect there.
- The lists are the applications' own. Where a list is of puzzles, the sorting
  into *in reach of a scan* and *left to a person* is a judgement, written down
  in `tools/benchmark/truth/` where it can be argued with.
- A weakness counts as found when a finding names its class at its place. Whether
  the finding's text would let a developer fix it is not measured.

## Changes made to the engine because of a benchmark result

- 2026-11-21: The client that keeps a scan's connections open kept cookies between requests, so on DVWA a request sent as nobody carried the scan's own session and the second account could not sign in during a scan. Fixed in the transport (a correction, not a fitting: no check was changed to find more here). It keeps a request sent as nobody from being answered as the scan's own account on any site that keeps its session id at sign-in, and lets the account checks run on DVWA at all. (The "served without a session" findings DVWA still draws are another matter: those pages are public, and the check reports them all the same.)
- 2026-11-21: A pentest's rounds were scoped to no function, so the checks that ask as an account never asked for the objects under an API's approved functions in a pentest — only in a Focus scan. The benchmark runs pentests, and showed VAmPI's objects unasked. A round's account checks are now handed the target's approved functions (reading only; nothing else of the round is scoped to them). A change to how a pentest is planned for every target with a catalog, not a check fitted to VAmPI — but its number here moves because of it.
- 2026-11-21: The access matrix took a page to be its account's own when the account's user name occurred in its text. DVWA's account is called "admin", a word its public README, About and instructions pages contain: each was rated a high-severity page behind the login served without a session. A user name counts now only as a word of its own, and not at all when it is a word any page might hold; and pages nothing says are somebody's are filed as one finding to go through, not one each. A correction for every target whose account has a common name. It lowers DVWA's false reports.
- 2026-11-21: A pentest could choose the classes that attack pages only once a round had found pages. An API has functions instead, and SQL injection, command injection and the default sign-ins each had a function for those that a pentest of an API never reached — so the sign-in tests never ran on VAmPI either. Such a class can be chosen where the target has approved functions, and is handed them. A change to how a pentest is planned for every API; VAmPI's number moves because of it.
- 2026-11-21: The default sign-ins are never guessed at for the run's own accounts, so DVWA's administrator — set up as admin with a password of that list — went unreported. An account given to the scan with a default pair, or with its user name as its password, is now reported from the login it was given, without a request. It applies to any target set up that way.
- 2026-11-21: Verbose errors were told by signatures of PHP, Java, .NET and Python. Juice Shop is an Express application over SQLite, and its error pages were a server error and no more. Signatures for Node, SQLite and Sequelize were added — and, so that the list is not the benchmark's, for Go, Rails, Django, Laravel, PostgreSQL and SQL Server as well.
- 2026-11-21: A Content-Security-Policy counted as weak for 'unsafe-inline', a wildcard or a bare scheme. DVWA's exercise allows script from a paste site, which none of those is. A policy that lets script in from a host anyone can publish on (paste sites, package mirrors, every site of a hosting platform) is now weak too. The list of such hosts is general; of the hosts DVWA's policy names it holds the two paste sites and no other.
- 2026-11-21: The directory check asked for the names on its list. Juice Shop's /ftp is on no list but in its robots.txt. The folders a robots.txt keeps robots out of are asked for now (ten at most), and a listing written by Express' serve-index is recognised. The name "ftp" was not added to any list.
- 2026-11-21: Markup a page's own script writes was seen by no check: the server writes nothing back, so the reflection check had nothing to read. DVWA has such a page. Where a scan renders pages, its browser is now asked whether a script in a parameter the crawl saw a page take runs (GET only, bounded). A new check for every rendered scan. A value read from the fragment — a single-page application's route, as in Juice Shop — is not asked.
- 2026-11-22: Three tests were added after the run of 2026-11-22, each agreed with the owner before it was built because each sends something new under both keys. Ten wrong passwords in a row for a further account, to see whether a sign-in limits them (the benchmark's three applications each have a sign-in without a limit, and only a by-product of the default sign-ins spoke of it). A quote and a pause written into the target's own sign-in, as a user that does not exist (Juice Shop's sign-in is injectable, and no check ever sent the sign-in anything). And a registration sent a property it does not offer (VAmPI and Juice Shop both make an administrator of whoever asks). Tests for every target that signs in or registers; these applications are where the gaps showed.
- 2026-11-22: A sign-in function that answers "does not exist" or "not correct" was not understood as refusing a wrong password, so nothing was said of whether VAmPI limits sign-ins while it tells its user names apart. The words were added to what counts as such an answer. A database's syntax error is now read where a page writes its quotes as character references, as Juice Shop's error page does.
- 2026-11-22: What the run of 2026-11-22 still reported falsely on DVWA was gone through, one kind at a time. The cross-site form test took a page that answers a forged post with itself for one that took it: it now asks whether what it sent is shown back, as the valid submission's was. ZAP's alerts that ZAP itself rates as information and no risk are no longer filed as findings: they are listed with the run. And a pause ZAP reports is asked again by the scan's own client, twice with ZAP's value and twice without: one that is not there again was a slow answer on a loaded host, and is not filed. Three changes for every target ZAP is run against; they remove false reports here, and none adds a finding.
- 2026-11-22: The false reports left on DVWA and Juice Shop were all words or digits ZAP matched without knowing what they were. Two of its passive rules are no longer filed as findings and are listed with the run instead: "Timestamp Disclosure", which fires on any run of digits that could be a date (a product id, a Steam community id), and its two error-disclosure rules where the answer is a document the server hands out as text (DVWA's README quotes an error message). An error page of the application is filed as before. For every target ZAP is run against; it removes reports and adds none.
- 2026-11-22: Not a change to what the engine finds, and it moves the numbers a reader looks at: a finding the engine was not sure of is a lead, listed apart from the findings in every report until a person confirms it. The scorecard counts leads as found and as false exactly as before, and says beside each total how much of it is established. No check's confidence was changed to make a number look better.
- 2026-11-22: DVGA was added and its first run found one of its ten weaknesses in reach. Its GraphQL endpoint answers a GET, and its fields run for a POST only: every ordinary query the check sent by GET came back as an error, a quote did nothing to an error, and the check called the endpoint clean. Two general corrections: where a run may send a POST (both keys), the fields are asked by POST, as an application's own pages ask them; and fields that answer nothing but an error to an ordinary GET are said to be untested, in the run's own record, instead of passing for clean. In a pentest the GraphQL check runs in the reconnaissance round, which sends no POST: there the second correction applies and the first does not, so DVGA's number does not move for it.
- 2026-11-22: The calls the scan's browser sees an application's scripts make are kept by their shape, and the benchmark sends them to the Function Catalog and approves them after each round, as a tester would. Built for applications with no description of their API, which Juice Shop is. General; what it moved is in the scorecard.
- 2026-11-22: Gitea was added as an application that is sound, and its first run reported a critical SQL injection with high confidence — the one kind of result a report carries with no person in between. The condition test read the page twice to learn what of it stays put, and Gitea prints how long each page took to make: a figure that read "1ms" both times, and "2ms" for two false conditions in a row, was taken for a part of the page the database had removed. A condition a page seems to follow is now asked four more times — the page as it is, the condition true, the condition false — and has to answer the same way every time; a page that shows it varies by itself is not asked a second kind of condition. For every target; it costs up to twelve requests where a condition was followed, and makes the proof one that chance does not pass.
- 2026-11-22: The same run called Gitea's published API description a function "for signed-in users" that answers without a session — high severity, high confidence. The calls the scan's browser sees were being marked as sent signed in because the scan was, and a browser sends its session to what is public too. A call seen by the scan's browser no longer says who the function is for: that is the person's to say in the catalog. (This was a fault of the change that keeps those calls, made the same day and found before it was released.)
- 2026-11-22: Gitea's forms carry no anti-CSRF field and are refused without a token all the same: its script sends one in a request header. The passive check of a page's forms now reads whether the page hands its script such a token (a meta tag, a variable, the header's name, htmx's attribute) and files nothing for the forms of a page that does. For every target; it removes a lead on applications built this way, and what would refuse a forged form remains the cross-site test's to try.
- 2026-11-22: With the calls of a page's scripts kept, Juice Shop's run showed which calls the scan's browser never saw: those of every view but the first. The application keeps its views in the fragment (#/basket) and names them, on its buttons, by its router's own attribute (routerLink="/basket") — which the crawl read as a path of the server, fetched, and was handed the same shell for. Where a page's anchors show that its views are kept in the fragment, a view a router's attribute names is now opened as the route it is. A page may open ten such routes (it was six) and make sixty requests (it was forty): an application of this kind spends thirty on starting. And the polling of a real-time connection (Engine.IO's, which names itself by its parameters) is not kept as a call to a function. For every application drawn in the browser; the plan's estimate for a rendering crawl grows by half.
- 2026-11-22: Asked by POST, DVGA's filter answered the check's quote with SQLite's syntax error — and the error was not recognised. SQLite quotes the text it stopped at, the value sent held a double quote, and the signature allowed none inside the quoted text. It allows one now. A signature for every target that runs on SQLite; DVGA is where it showed.
- 2026-11-22: Not a change to the engine, and it moves Juice Shop's numbers: the benchmark now signs in to Juice Shop as a tester signs in to an application drawn in the browser — by a recording of the sign-in, which the scan's browser repeats — instead of replaying the login as a request. The replayed login signs the scan's client in and not its browser, so the crawl's browser opened every view as a visitor and never saw what the views of a signed-in customer ask the API for.
- 2026-11-22: On Juice Shop the reconnaissance suspected an SQL injection in the search (a quote, a database error) and the next round showed it (a condition the page follows, six times over) — and the stored finding kept the first round's words: "possible", medium confidence, a lead, under the second round's evidence. A finding seen again by a check that is surer now takes that check's title and confidence; one seen again by a check that is less sure keeps what it had. For every target scanned more than once; it is what lets a finding that has been proven count as established.
- 2026-11-22: DVGA stood at three of ten, and two of the seven it missed were not mutations: its console, and what a pentest does with a GraphQL endpoint at all. A pentest now has a round that asks a GraphQL endpoint by POST — offered where a round found one — and the GraphQL check asks the endpoint's address and six usual ones for a console. General: for every target with a GraphQL API. DVGA was run again for it, three times, into the three stored runs; the other six applications stand as they were run at the commit before, since neither change sends anything to a target without a GraphQL endpoint. Suggested field names are still reported only where introspection is off, on purpose, and DVGA's four mutations are sent by nothing: both remain misses.
- 2026-11-22: DVGA's mutations were sent by nothing, and three of the four are now tested — decided with the owner first, since each is a state-changing test: a marked value in a mutation that makes something, with the pages read again and drawn in the scan's browser; an address of the callback listener in an argument that names one; an echo of a product after an argument a tool is run with. At most three mutations a test, each named in the plan a person approves, none that changes or removes what is there; what a mutation makes stays, and the plan says so. General: for every target whose GraphQL API gives its schema. On DVGA it finds the stored value in createPaste and the command in importPaste, both established, and the fetch through importPaste as a lead (the callback comes from the container's address, not the one the benchmark publishes). The fourth, a file written wherever its name points, is left to a person on purpose: it cannot be undone.
- 2026-11-22: The first run of the mutation tests on DVGA had them in a round that also crawled — and a round that crawls is handed no pages of an earlier round, so its plan named the base address alone for the stored-value test to read again. A round that lists mutations now names, for that test, the pages an earlier round was served, whether or not it crawls; and since only four of them are drawn in the browser, the ones whose own text names the endpoint are drawn first. General: for every target whose pages are filled from its GraphQL API.
- 2026-11-22: To draw DVGA's pages for the stored value, the scan's browser has to let through what their own script asks the API for — a POST of a query. That is a change to a rule the browser kept without exception (a page's script sends no write): while a page is drawn for a stored value, and at no other time, a POST to the GraphQL endpoint the scan found is admitted where it holds queries and nothing else. A mutation from a page is still refused. For every application whose pages are filled by a GraphQL query.
- 2026-11-22: Not a change to the engine: the benchmark's stack can start the callback listener (RS_BENCHMARK_CALLBACK), without which the fetch test is not planned. DVGA was run with it. The other six applications were not run again and had none; with one, their plans would also hold the out-of-band check, which their stored runs do not. And not a change to the engine either: DVGA's answer key now names the mutation each of its two command injections is in. One finding, about importPaste, had been counted for both — the other, systemDiagnostics, is left to a person and was not found.
- 2026-11-22: With the fetch test, ZAP reported a private address given away by DVGA's audit page — the address of the benchmark's own callback listener, which the test had sent and the page lists back. ZAP's "Private IP Disclosure" is now listed for the run, not filed, where the address is the listener's own host; any other private address is filed as before. General: for every target with a page that shows what it was sent.
- 2026-11-26: The list of secrets a session token's signature is tried against was a few dozen words, and VAmPI's key ("random") was not among them. It was widened to about 150 — the words tutorials, library documentation and framework templates sign with, placeholders left in place, an empty key — and each is tried as written, in capitals and capitalised. The list was written from what such samples use, not from the answer keys; "random" is one of its words, and VAmPI's number moves because of it. Nothing more is sent: the secret is worked out from the token.
- 2026-11-26: The files a site should not serve now include /metrics, where what is served is Prometheus's text format (a "# TYPE" line): the routes, versions and load an application counts about itself. One more request per scan. Juice Shop serves it, and its number moves because of it. (Its access logs under /support/logs are still missed: that path is the application's own, and a list fitted to it would find nothing elsewhere.) The finding is worded and classed as what it is — system information given to whoever asks (CWE-497) — and not as a file that leaks credentials (CWE-538), which is how the first run on Juice Shop filed it and why the answer key, rightly, did not count that as its weakness.
- 2026-11-26: The first run after the work of 26 November (places, tactics, facts, follow-ups, the director) showed two defects of that work, and both are corrections of it, not fittings. A new probe of a path's segments reported script injection on VAmPI for a value its error page writes into its title: nothing runs there (checked by hand and in a browser). The probe now sends the closing tags of the elements that hold text and reports only where they come back as markup. And an engine's requests count against the request budget since that work: on Gitea ZAP's attack used the budget up and the classes after it were never run — fourteen findings of the run before were not looked for. An engine now leaves the stages after it a share, where there are any.
- 2026-11-27: The request budget's default went from 5,000 to 50,000, the owner's decision after the run on 5,000: with engines counted, ZAP's attack was refused 2,000 to 3,800 requests a round on DVWA, Gitea and Juice Shop. The stored run is on 50,000 and no round was cut short by the budget. The benchmark gives a round 90 minutes in place of 40 (ZAP's attack ends at its own 30-minute limit now, not at the budget). General: a default, for every target.
- 2026-11-27: DVWA's command injection, found by every run before, was missed: the safety work of 26 November had put "exec" among the words that mark a link as doing something when merely asked for, and the page of that module is /vulnerabilities/exec/ — not crawled without both keys, not attacked with them. "exec" is off the built-in list ("execute" stays; a target's own settings can name it). This is the nearest thing to a fitting on this list — a word taken off because an application here has a page of that name — and it is said as one; the reason given for it is that the word names the page a command is typed into, as "pay" and "send" name pages with a form. Found on the way and general: a reconnaissance that left action links alone was complete and no later round went back; where both keys can be turned it is now proposed once more, in the round that follows such links.
- 2026-11-27: Juice Shop stood at 8 of 21 against targets of 12, 14 and 16, and the owner asked for the scanner to be brought to them. Each miss was traced on a run of the pinned image, and what kept the scan from it was changed where that is general — for every application of the kind, with a stand-in and a "must not report" twin in the test suite. No path, name or value of Juice Shop's is in the engine. What was changed: an API's answers no longer use up the crawl's page cap, so the page the server draws itself (/profile) is read; an address that sends the visitor elsewhere is asked whether its parameter decides where, also behind an allow-list; the scan's browser opens forty of an application's views in place of nine and asks about a view's own parameter (the search view's script injection); a list of an API is followed to one of its objects, which is the function the account checks need (/api/Users/{id}); an object whose address says it takes a write is sent back as it was read with no session (a product changed by anyone); a form field that asks for an address is handed the callback listener's (the profile picture's fetch); a password a script gives a name to is reported. Its number moves because of all of it; DVWA's open redirect, which only ZAP had reported, is now the engine's own finding.
- 2026-11-27: What that work cost and what it did not reach, said here because a scorecard shows neither. A reconnaissance of Juice Shop sends about 2,100 requests where it sent 1,200, and its second round about 5,200 where it sent 2,600: the per-address checks run on up to sixty API answers beside thirty pages, and each files its own finding of what is the same for all of them (a wildcard CORS header, no Cache-Control) — "found beside the list" grows by those. ZAP reported two things on pages not read before that are not there, both leads, both judged false by hand: a reflected script in the address of the profile picture — its reflected scripts are now asked again by the scan's own client with a marker, as its pauses are, and this one is no longer filed, nor one on DVWA that ZAP had put down to the wrong field — and a debug message in the list of the shop's hints, which stays: Juice Shop has two false reports where it had one, neither established. The first form of the test for a write taken with no session filed a lead on DVWA, whose demonstration API answers a write and keeps nothing; it now reports only what the object, read again, shows. Still missed, and why: the access logs (an address nothing names), the registration's two weaknesses and the basket's negative quantity (their requests are sent by a form of the single-page application whose fields have no names, which the input tests cannot yet fill and capture), the complaint upload (the same, with a file), the vulnerable library (its version is in a backup file the server refuses without a trick of encoding).
- 2026-12-12: On OWASP crAPI the scan gave its session up in the round that carries most of the tests. The page verifies its token by a POST that has the token in its body; the SQL injection test changed that body, crAPI answered 401 to the changed token, and the transport took each such answer for a dropped session: it signed in again, did not repeat the request (it had a body), and after five such sign-ins called the session lost and asked nothing more. The session had never been lost. A request that carries a body or changes state, answered as to someone logged out, is now followed by the target's logged-in check where it has one: if the check passes with the session as it stands, nobody is signed in again and that path's answers are not followed up further. A correction to how a session is watched on every target with a logged-in check, not a check fitted to crAPI: no test was changed to find more there. A session that is really dropped fails the check and is signed in to again as before (api/tests/test_review_net.py).

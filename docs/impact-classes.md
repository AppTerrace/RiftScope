# Impact classes: what each check may send

Generated from `api/app/scanning/impact.py` by `python -m app.scanning.impact` (run in `api/`); a test fails when this file and the code differ. Do not edit it by hand. The decision is in `docs/adr/0010-impact-classes.md`.

## The classes

| Class | What a request of it is |
|---|---|
| `reads` | A request a visitor's browser could send: an address the site links or publishes, by GET, HEAD or OPTIONS. Nothing made to break anything. |
| `signs_in` | Signing the test accounts in and out: the one kind of request that changes state on the target (a session) without the destructive authorization. |
| `probes` | A request that reads, carrying input made to provoke: an injection string, a forged header, a guessed path, an address asked as another account. By GET, HEAD or OPTIONS, or a POST to a function a person marked as one that only reads. |
| `changes_state` | The target's own functions that write, used as built: a form sent, an object changed. What it makes stays. |
| `destructive` | Requests made to break in or break: attack payloads in writes, guessed passwords, uploaded files, commands. May damage data, lock accounts or load the target. |

**Safe mode** is a scan that carries `reads`, `signs_in` and `probes` and nothing else: no request that changes state, except signing the test accounts in and out. `changes_state` and `destructive` are carried only by a scan that holds both keys of the destructive authorization: the project's authorization on record permits it, and the scan asked for it.

## What each check declared

The name is the one the request log and the scan's timeline file its requests under. A dash in the third column: it is refused a write in every scan.

| Name | Class in safe mode | Class with both keys | What it sends |
|---|---|---|---|
| `auth.login` | `signs_in` | – | the sign-in of the scan's own account, as its settings describe it |
| `crawl` | `reads` | `changes_state` | the pages the site links, and forms sent by GET with ordinary values; with both keys also links named for an action (add, delete). In a plan that looks for parameter names (Thorough) its class is probes: the pages are asked about a list of names |
| `security_headers` | `reads` | – | the pages already read |
| `banner_disclosure` | `reads` | – | the pages already read |
| `insecure_cookies` | `reads` | – | the pages already read |
| `cors_misconfig` | `probes` | – | a page asked with an Origin header of another site, and of sites named like it |
| `transport_security` | `reads` | – | the base address over the other scheme |
| `tls_certificate` | `reads` | – | TLS handshakes, one for each protocol version; and to a server that speaks TLS 1.3 two ClientHellos that name key-exchange groups and offer a key share for none, to read which group it picks: no handshake is completed |
| `well_known_files` | `reads` | – | security.txt, robots.txt and the cross-domain policy files |
| `page_content` | `reads` | – | the pages already read |
| `client_scripts` | `reads` | – | the script files the pages load, and the source maps those name |
| `verbose_errors` | `probes` | – | one address that is not there, with a quote in a parameter |
| `input_reflection` | `probes` | `changes_state` | a marker in each parameter of a page; with both keys also of a page named for an action |
| `open_redirect` | `probes` | `changes_state` | another site's address in redirect parameters; with both keys also of a page named for an action |
| `http_methods` | `reads` | – | one OPTIONS request |
| `api_exposure` | `probes` | – | the usual addresses of API documentation and a GraphQL schema; the opening handshake of the WebSocket addresses the target's scripts name, with another site's origin; the versioned API addresses the run knows, at older versions |
| `host_header` | `probes` | – | one GET with forwarded-host headers |
| `injection_probes` | `probes` | `destructive` | template arithmetic, a line break and a file path in each parameter; with both keys the same in the bodies of functions that write, and in the parameters of a page named for an action; and, where the target's settings declare it an AI application, the probes for one at a function marked as taking a prompt, two of which store a text through an approved function and remove it again where an approved DELETE takes it |
| `out_of_band` | `probes` | `changes_state` | the callback listener's address in parameters that take an address; with both keys also of a page named for an action |
| `graphql` | `probes` | `destructive` | queries by GET with a quote in an argument; with both keys queries by POST and, of the mutations the plan lists, those that make something: sent with marked markup, the callback listener's address or an echo command |
| `access_matrix` | `probes` | `changes_state` | each page asked as each test account and as nobody, by GET and HEAD; with both keys also the links named for an action |
| `session_management` | `probes` | – | pages asked by GET with an old, a changed, a malformed and no session; one spare session signed out (counted as signs_in) |
| `directory_listing` | `probes` | – | the directories of the pages read |
| `sensitive_files` | `probes` | – | a list of file names sites leave behind |
| `input_validation` | not run in safe mode | `changes_state` | each approved form once valid, then once for each test of a field |
| `host_discovery` | `probes` | – | a connection attempt to each address of a range; where the plan says so, an ICMP echo and one query on a few UDP ports as well |
| `network_services` | `probes` | `destructive` | a connection attempt to each listed TCP port of a host; where the plan says so, a greeting to each port that accepts and one query to each listed UDP port; to a service that announces itself as SSH one more connection, on which the algorithm lists it sends unasked are read (the scanner's SSH identification line is sent on it only where the installation is set to: RS_SCAN_SSH_IDENTIFICATION); with both keys, in a plan that says so, a short fixed list of default credentials at the services found |
| `nuclei` | `probes` | `destructive` | the screened templates, by GET, HEAD and OPTIONS; with both keys also those marked intrusive, by any method |
| `zap` | `reads` | `destructive` | each page of the run once, read by ZAP's passive rules; with both keys, in a plan that says so, ZAP's active scan of their parameters |
| `active_sql_injection` | not run in safe mode | `destructive` | SQL payloads in forms and bodies |
| `brute_force` | not run in safe mode | `destructive` | a short list of passwords at the sign-in |
| `command_injection` | not run in safe mode | `destructive` | shell syntax in forms and bodies |
| `file_upload_abuse` | not run in safe mode | `destructive` | files a server should refuse |
| `api_access_control` | not run in safe mode | `changes_state` | the approved functions asked as each account, their writes included |
| `api_input_validation` | not run in safe mode | `changes_state` | the writes of the approved functions, each breaking one stated rule |
| `business_flow` | not run in safe mode | `changes_state` | the one recorded flow, run again with one thing wrong each time |
| `model_requests` | `probes` | `destructive` | requests a model wrote, each screened before it is sent: a GET of a path, a place asked as another account; with both keys a value the model wrote, held to the rules of the attack classes' own values, by GET, POST, PUT or PATCH |

## What a scan of each intensity carries

Without the destructive authorization, for a target with a login. A crawl, where the plan has one, adds `crawl` (`reads`; `probes` in a Thorough plan, whose crawl asks the pages about a list of parameter names); the engines, where the plan has them, add `nuclei` (`probes`) and `zap` (`reads`). Active is the default.

| Intensity | Carries | Checks |
|---|---|---|
| passive | `reads`, `signs_in`, `probes` | `security_headers`, `banner_disclosure`, `insecure_cookies`, `cors_misconfig`, `transport_security`, `tls_certificate`, `well_known_files`, `page_content`, `client_scripts` |
| active | `reads`, `signs_in`, `probes` | `security_headers`, `banner_disclosure`, `insecure_cookies`, `cors_misconfig`, `transport_security`, `tls_certificate`, `well_known_files`, `page_content`, `client_scripts`, `verbose_errors`, `input_reflection`, `open_redirect`, `http_methods`, `api_exposure`, `host_header`, `injection_probes`, `out_of_band`, `graphql`, `access_matrix`, `session_management` |
| thorough | `reads`, `signs_in`, `probes` | `security_headers`, `banner_disclosure`, `insecure_cookies`, `cors_misconfig`, `transport_security`, `tls_certificate`, `well_known_files`, `page_content`, `client_scripts`, `verbose_errors`, `input_reflection`, `open_redirect`, `http_methods`, `api_exposure`, `host_header`, `injection_probes`, `out_of_band`, `graphql`, `access_matrix`, `session_management`, `directory_listing`, `sensitive_files` |

## What this does not hold

- A link that changes something when it is requested, and is not named for what it does (no `add`, `delete` or other action word in its address), is requested like any page: a class is declared by the check, not learned from the target.
- An engine's requests inside an HTTPS tunnel are not seen by the scope proxy: there its own configuration holds it to its class (the screened templates, ZAP's passive mode), and its requests are counted under the engine's class.
- `changes_state` and `destructive` are permitted together, by the one destructive authorization; a plan still lists which of the two it carries, and the client holds the run to that.

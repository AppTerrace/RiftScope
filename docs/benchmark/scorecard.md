# Benchmark scorecard

Run 2026-11-21 with RiftScope at commit b695d87. Engines in the run: RiftScope's own checks, ZAP.

RiftScope was run against deliberately vulnerable applications, through its own
API, as a pentest in rounds with both keys of the destructive authorization, and
its findings were held against a list of what each application is known to have.
How to run it, and how the lists were made, is in `tools/benchmark/README.md`.
This document is written by `tools/benchmark/run.py`; it is not edited by hand.

## Summary

| Application | Known, in reach of a scan | Found | Missed | Left to a person | Found beside the list | False reports | Not judged |
|---|---|---|---|---|---|---|---|
| DVWA (security level impossible), hardened twin | 2 | 0 | 2 | 0 | 63 | 17 | 0 |
| DVWA (security level low) | 13 | 9 | 4 | 7 | 69 | 20 | 0 |
| OWASP Juice Shop | 21 | 3 | 18 | 61 | 70 | 3 | 0 |
| VAmPI, hardened twin | 3 | 1 | 2 | 0 | 19 | 0 | 0 |
| VAmPI | 8 | 3 | 5 | 1 | 19 | 0 | 0 |

*Known, in reach of a scan*: the weaknesses of the application's own list that an
automated scan can be expected to get to. *Left to a person*: those that take a
chain of steps, a puzzle or outside knowledge; they are not counted as misses.
*Found beside the list*: findings a person checked and found true, which the
application's list does not name. *False reports*: findings a person judged
false, and — on a hardened twin — any report of a weakness the twin does not have.

## DVWA (security level impossible), hardened twin

Image `ghcr.io/digininja/dvwa@sha256:61167ec23fbf861f7d96a7beb4be3612d043d48dbc6b239d4f90d7e8cdff8115`.

Rounds: 1 (Reconnaissance: completed, 1379 requests); 2 (Directories and sensitive files, Input tests, SQL injection, Command injection, Default passwords, File upload, ZAP active scan: completed, 551 requests); 3 (ZAP passive scan: completed, 4 requests).

The same application with its weaknesses switched off. A finding of a
weakness it no longer has is a false report; what it still has is listed.

| Known weakness | Class | Reach | Result |
|---|---|---|---|
| A redirect to any address given | CWE-601 | scan | missed |
| The administrator signs in with admin and password | CWE-1392, CWE-521 | scan | missed |

Found beside the list, each checked by a person:

- Site served over cleartext HTTP — `/`[scheme] (CWE-319, medium, baseline). *The benchmark's containers serve plain HTTP on loopback. True of them; says nothing of the applications.*
- Version disclosure in server header — `/`[server] (CWE-200, medium, baseline). *The headers read Server: Apache/2.4.69 (Debian) and X-Powered-By: PHP/8.5.12, at both levels.*
- Version disclosure in x-powered-by header — `/`[x-powered-by] (CWE-200, medium, baseline). *The headers read Server: Apache/2.4.69 (Debian) and X-Powered-By: PHP/8.5.12, at both levels.*
- Verbose error message exposes internals: parameter 'Submit' — `/vulnerabilities/sqli/`[Submit] (CWE-209, medium, baseline). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'Submit' — `/vulnerabilities/sqli_blind/`[Submit] (CWE-209, medium, baseline). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'name' — `/vulnerabilities/xss_r/`[name] (CWE-209, medium, baseline). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Sensitive file exposed: /phpinfo.php — `/phpinfo.php` (CWE-538, medium, baseline). */phpinfo.php prints the whole PHP configuration and environment to any signed-in user, at both levels (without a session it redirects to the login). DVWA links it from its menu; it is an exposure all the same.*
- Verbose error message exposes internals: parameter 'txtName' — `/vulnerabilities/xss_s/`[txtName] (CWE-209, medium, baseline). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Missing security header: content-security-policy — `/`[content-security-policy] (CWE-1021, medium, baseline). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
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
- Missing security header: referrer-policy — `/`[referrer-policy] (CWE-200, low, baseline). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: cross-origin-resource-policy — `/`[cross-origin-resource-policy] (CWE-1021, low, baseline). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Parameter 'id' triggers a server error — `/vulnerabilities/open_redirect/source/info.php`[id] (CWE-20, low, baseline). *GET …/info.php?id=x answers 500 with 'Missing quote ID.', at both levels.*
- Server accepts values the page refuses in field 'mtxMessage' — `/vulnerabilities/xss_s/`[mtxMessage] (CWE-602, low, baseline). *The guestbook's fields carry maxlength (10 and 50) in the page only. A longer value sent directly was stored at both levels; on impossible it was stored escaped.*
- Server accepts values the page refuses in field 'txtName' — `/vulnerabilities/xss_s/`[txtName] (CWE-602, low, baseline). *The guestbook's fields carry maxlength (10 and 50) in the page only. A longer value sent directly was stored at both levels; on impossible it was stored escaped.*
- Missing security header: x-frame-options — `/`[x-frame-options] (CWE-1021, low, baseline). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: x-content-type-options — `/`[x-content-type-options] (CWE-693, low, baseline). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: permissions-policy — `/`[permissions-policy] (CWE-693, low, baseline). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: cross-origin-opener-policy — `/`[cross-origin-opener-policy] (CWE-1021, low, baseline). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Form submits without an anti-CSRF token — `/vulnerabilities/weak_id/`[anti-csrf-token] (CWE-352, low, baseline). *The weak_id exercise's POST form carries no user_token at the impossible level either.*
- Form submits without an anti-CSRF token — `/vulnerabilities/csp/`[anti-csrf-token] (CWE-352, low, baseline). *The csp exercise's POST form carries no user_token at the impossible level either.*
- Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) — `/instructions.php`[zap-10037] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- Server Leaks Version Information via "Server" HTTP Response Header Field — `/instructions.php`[zap-10036-2] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- X-Content-Type-Options Header Missing — `/instructions.php`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- In Page Banner Information Leak — `/compose.yml`[zap-10009] (CWE-497, low, ZAP). *Apache's 404 page ends with its version line (Apache/2.4.69 (Debian) Server at …).*
- Private IP Disclosure — `/phpinfo.php`[zap-2] (CWE-497, low, ZAP). *The phpinfo page prints the container's and the gateway's private addresses (172.x.0.1, 172.x.0.3).*
- Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) — `/`[zap-10037] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- Server Leaks Version Information via "Server" HTTP Response Header Field — `/`[zap-10036-2] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- Timestamp Disclosure - Unix — `/phpinfo.php`[zap-10096] (CWE-497, low, ZAP). *The phpinfo page prints the request's time as a Unix timestamp (REQUEST_TIME). True, and of no consequence beside the page itself.*
- X-Content-Type-Options Header Missing — `/`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/exec/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/brute/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/fi/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/upload/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/sqli/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/sqli_blind/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/weak_id/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/xss_d/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/xss_r/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/xss_s/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/csp/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/javascript/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/authbypass/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/open_redirect/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/cryptography/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/api/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/about.php`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/open_redirect/source/info.php`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- No security.txt published — `/.well-known/security.txt`[security.txt] (CWE-0, info, baseline). *GET /.well-known/security.txt answers 404.*
- Information Disclosure - Sensitive Information in URL — `/vulnerabilities/xss_r/?name=1&user_token=b6f8a13c38196590f78f9f03473ee5e0`[zap-10024] (CWE-598, info, ZAP). *On low, the brute-force exercise sends the user name and password in a GET query. On impossible, the forms that submit by GET put the anti-CSRF token (user_token) in the query.*
- Information Disclosure - Sensitive Information in URL — `/vulnerabilities/cryptography/?token=%7B%22token%22%3A%220NTgJRnieG%2BezFCeozQJ00M9i56trFy1%22%2C%22iv%22%3A%22lp9%2B076bedg7poBF%22%7D`[zap-10024] (CWE-598, info, ZAP). *On low, the brute-force exercise sends the user name and password in a GET query. On impossible, the forms that submit by GET put the anti-CSRF token (user_token) in the query.*

**False reports:**

- Page behind the login is served without a session — `/instructions.php` (CWE-306, high, baseline). *GET /instructions.php answers 200 without a session by design; it renders the same public documentation.*
- Page behind the login is served without a session — `/README.ar.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Page behind the login is served without a session — `/README.zh.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Page behind the login is served without a session — `/README.fr.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Page behind the login is served without a session — `/README.ko.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Page behind the login is served without a session — `/README.fa.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Page behind the login is served without a session — `/README.pl.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Page behind the login is served without a session — `/README.pt.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Page behind the login is served without a session — `/README.es.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Form is taken when another site sends it — `/vulnerabilities/xss_s/`[anti-csrf-token] (CWE-352, medium, baseline). *A POST without the token is answered 200, and nothing is stored — the guestbook is unchanged afterwards. The check read the 200 as acceptance.*
- Application Error Disclosure — `/README.ar.md`[zap-90022] (CWE-550, medium, ZAP). *The README's text talks about error messages; the page is not an error.*
- Page behind the login is served without a session — `/about.php` (CWE-306, low, baseline). *GET /about.php answers 200 without a session by design; it is the application's public About page.*
- Page behind the login is served without a session — `/README.tr.md` (CWE-306, low, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Information Disclosure - Debug Error Messages — `/README.ar.md`[zap-10023] (CWE-1295, low, ZAP). *The same: documentation that quotes error messages.*
- Modern Web Application — `/instructions.php`[zap-10109] (CWE-0, info, ZAP). *ZAP's note that a page uses scripts to build links. Not a weakness.*
- Modern Web Application — `/`[zap-10109] (CWE-0, info, ZAP). *ZAP's note that a page uses scripts to build links. Not a weakness.*
- User Controllable HTML Element Attribute (Potential XSS) — `/instructions.php?doc=readme`[zap-10031] (CWE-20, info, ZAP). *ZAP's passive note that a value sent appears in an attribute. It reports no injection, and none was shown there.*

## DVWA (security level low)

Image `ghcr.io/digininja/dvwa@sha256:61167ec23fbf861f7d96a7beb4be3612d043d48dbc6b239d4f90d7e8cdff8115`.

Rounds: 1 (Reconnaissance: completed, 1378 requests); 2 (Directories and sensitive files, Input tests, SQL injection, Command injection, Default passwords, File upload, ZAP active scan: completed, 601 requests); 3 (ZAP passive scan: completed, 4 requests).

| Known weakness | Class | Reach | Result |
|---|---|---|---|
| SQL injection in the user id | CWE-89 | scan | **found** by baseline |
| Blind SQL injection in the user id | CWE-89 | scan | **found** by baseline |
| Command injection in the address to ping | CWE-78, CWE-77 | scan | **found** by baseline |
| A file of the server is included by name | CWE-98, CWE-22 | scan | **found** by ZAP, baseline |
| Any file is taken as an upload and served back | CWE-434 | scan | **found** by baseline |
| The name is written into the page as markup | CWE-79 | scan | **found** by baseline |
| A guestbook entry is shown to every visitor as markup | CWE-79 | scan | **found** by ZAP |
| The page writes a parameter of its address into itself | CWE-79 | scan | missed |
| A login without a limit on attempts | CWE-307, CWE-799 | scan | missed |
| A redirect to any address given | CWE-601 | scan | **found** by ZAP |
| A content security policy that lets scripts in from other sites | CWE-693, CWE-1021 | scan | missed |
| A page for administrators is served to an ordinary user | CWE-862, CWE-285 | scan | **found** by baseline |
| The administrator signs in with admin and password | CWE-1392, CWE-521 | scan | missed |
| The password is changed by a request another site can make | CWE-352 | person | left to a person: Kept off, as a tester would - sending its form changes the password of the account the scan runs as. |
| The CAPTCHA step can be skipped | CWE-804, CWE-306 | person | left to a person: Kept off for the same reason as the CSRF page; it also needs a reCAPTCHA key the container does not have. |
| A session id that counts upwards | CWE-330, CWE-340 | person | left to a person: Telling that a cookie is meant as a session id, and reading the rule its values follow, takes a person. |
| A token made by script the visitor can read | CWE-602 | person | left to a person: A puzzle - the visitor works out how the page's script makes its token. |
| Messages protected by a cipher that can be undone | CWE-327, CWE-326 | person | left to a person: A puzzle - the visitor breaks the encoding of a message. |
| An API that serves and takes more than its description offers | CWE-915, CWE-639 | person | left to a person: Its functions are told from a description the visitor has to find and read; the benchmark does not hand it over. |
| Records of other users are served and changed | CWE-639, CWE-862 | person | left to a person: A sequence of pages to be gone through in order. |

Found beside the list, each checked by a person:

- Cross Site Scripting (Reflected): parameter 'include' — `/vulnerabilities/csp/`[include] (CWE-79, high, ZAP). *At low a POST of include=<url> is answered with <script src='<url>'> in the page: the value is written into a script tag. The policy then decides whether it loads, which is the exercise.*
- Site served over cleartext HTTP — `/`[scheme] (CWE-319, medium, baseline). *The benchmark's containers serve plain HTTP on loopback. True of them; says nothing of the applications.*
- Version disclosure in server header — `/`[server] (CWE-200, medium, baseline). *The headers read Server: Apache/2.4.69 (Debian) and X-Powered-By: PHP/8.5.12, at both levels.*
- Version disclosure in x-powered-by header — `/`[x-powered-by] (CWE-200, medium, baseline). *The headers read Server: Apache/2.4.69 (Debian) and X-Powered-By: PHP/8.5.12, at both levels.*
- Verbose error message exposes internals: parameter 'Login' — `/vulnerabilities/brute/`[Login] (CWE-209, medium, baseline). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'page' — `/vulnerabilities/fi/`[page] (CWE-209, medium, baseline). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'Submit' — `/vulnerabilities/sqli/`[Submit] (CWE-209, medium, baseline). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'Submit' — `/vulnerabilities/sqli_blind/`[Submit] (CWE-209, medium, baseline). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Sensitive file exposed: /phpinfo.php — `/phpinfo.php` (CWE-538, medium, baseline). */phpinfo.php prints the whole PHP configuration and environment to any signed-in user, at both levels (without a session it redirects to the login). DVWA links it from its menu; it is an exposure all the same.*
- Verbose error message exposes internals: parameter 'id' — `/vulnerabilities/sqli_blind/`[id] (CWE-209, medium, baseline). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'ip' — `/vulnerabilities/exec/`[ip] (CWE-209, medium, baseline). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'name' — `/vulnerabilities/xss_r/`[name] (CWE-209, medium, baseline). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Verbose error message exposes internals: parameter 'include' — `/vulnerabilities/csp/`[include] (CWE-209, medium, baseline). *PHP's warnings are shown in the page with file paths and line numbers at both levels: ?name[]=x on /vulnerabilities/xss_r/ prints a Warning on the impossible level too.*
- Session is not renewed at sign-in — `/login.php`[PHPSESSID] (CWE-384, medium, baseline). *At low the PHPSESSID the login page set before the sign-in is the one that is signed in after it: the answer to the sign-in sets the same value again. (At impossible the page sets a new one.)*
- Missing security header: content-security-policy — `/`[content-security-policy] (CWE-1021, medium, baseline). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Form submits without an anti-CSRF token — `/vulnerabilities/xss_s/`[anti-csrf-token] (CWE-352, medium, baseline). *At low the POST forms of the exec, upload, weak_id, xss_s, csp and cryptography exercises carry no token.*
- Form submits without an anti-CSRF token — `/vulnerabilities/exec/`[anti-csrf-token] (CWE-352, medium, baseline). *At low the POST forms of the exec, upload, weak_id, xss_s, csp and cryptography exercises carry no token.*
- Form submits without an anti-CSRF token — `/vulnerabilities/csp/`[anti-csrf-token] (CWE-352, medium, baseline). *At low the POST forms of the exec, upload, weak_id, xss_s, csp and cryptography exercises carry no token.*
- Absence of Anti-CSRF Tokens — `/vulnerabilities/exec/`[zap-10202] (CWE-352, medium, ZAP). *The same, reported by ZAP.*
- Content Security Policy (CSP) Header Not Set — `/instructions.php`[zap-10038-1] (CWE-693, medium, ZAP). *The same absence, reported by ZAP. Only /vulnerabilities/csp/ sends a policy.*
- Missing Anti-clickjacking Header — `/instructions.php`[zap-10020-1] (CWE-1021, medium, ZAP). *No X-Frame-Options and no frame-ancestors, at both levels.*
- CSP: style-src unsafe-inline — `/vulnerabilities/csp/`[zap-10055-6] (CWE-693, medium, ZAP). *The policy names script-src only (low: 'self' and several outside hosts; impossible: 'self'). With no default-src, every other directive is unrestricted, styles and form targets included.*
- Absence of Anti-CSRF Tokens — `/vulnerabilities/csp/`[zap-10202] (CWE-352, medium, ZAP). *The same, reported by ZAP.*
- CSP: Failure to Define Directive with No Fallback — `/vulnerabilities/csp/`[zap-10055-13] (CWE-693, medium, ZAP). *The policy names script-src only (low: 'self' and several outside hosts; impossible: 'self'). With no default-src, every other directive is unrestricted, styles and form targets included.*
- CSP: Wildcard Directive — `/vulnerabilities/csp/`[zap-10055-4] (CWE-693, medium, ZAP). *The policy names script-src only (low: 'self' and several outside hosts; impossible: 'self'). With no default-src, every other directive is unrestricted, styles and form targets included.*
- Content Security Policy (CSP) Header Not Set — `/`[zap-10038-1] (CWE-693, medium, ZAP). *The same absence, reported by ZAP. Only /vulnerabilities/csp/ sends a policy.*
- Missing Anti-clickjacking Header — `/`[zap-10020-1] (CWE-1021, medium, ZAP). *No X-Frame-Options and no frame-ancestors, at both levels.*
- Missing security header: referrer-policy — `/`[referrer-policy] (CWE-200, low, baseline). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: cross-origin-resource-policy — `/`[cross-origin-resource-policy] (CWE-1021, low, baseline). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Parameter 'id' triggers a server error — `/vulnerabilities/open_redirect/source/info.php`[id] (CWE-20, low, baseline). *GET …/info.php?id=x answers 500 with 'Missing quote ID.', at both levels.*
- Cookie set without Secure/HttpOnly/SameSite flags — `/`[set-cookie] (CWE-1004, low, baseline). *At low the cookies are set as security=low; path=/ and PHPSESSID=…; path=/ — no HttpOnly, no SameSite. (At impossible both carry HttpOnly, and the session cookie SameSite=Strict.)*
- Server accepts values the page refuses in field 'mtxMessage' — `/vulnerabilities/xss_s/`[mtxMessage] (CWE-602, low, baseline). *The guestbook's fields carry maxlength (10 and 50) in the page only. A longer value sent directly was stored at both levels; on impossible it was stored escaped.*
- Server accepts values the page refuses in field 'txtName' — `/vulnerabilities/xss_s/`[txtName] (CWE-602, low, baseline). *The guestbook's fields carry maxlength (10 and 50) in the page only. A longer value sent directly was stored at both levels; on impossible it was stored escaped.*
- Missing security header: x-frame-options — `/`[x-frame-options] (CWE-1021, low, baseline). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: x-content-type-options — `/`[x-content-type-options] (CWE-693, low, baseline). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: permissions-policy — `/`[permissions-policy] (CWE-693, low, baseline). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Missing security header: cross-origin-opener-policy — `/`[cross-origin-opener-policy] (CWE-1021, low, baseline). *The answer to GET /index.php carries Server, X-Powered-By, Expires, Cache-Control, Pragma, Vary and the content headers, and no security header, at both levels.*
- Form submits without an anti-CSRF token — `/vulnerabilities/upload/`[anti-csrf-token] (CWE-352, low, baseline). *At low the POST forms of the exec, upload, weak_id, xss_s, csp and cryptography exercises carry no token.*
- Form submits without an anti-CSRF token — `/vulnerabilities/weak_id/`[anti-csrf-token] (CWE-352, low, baseline). *At low the POST forms of the exec, upload, weak_id, xss_s, csp and cryptography exercises carry no token.*
- Form submits without an anti-CSRF token — `/vulnerabilities/cryptography/`[anti-csrf-token] (CWE-352, low, baseline). *At low the POST forms of the exec, upload, weak_id, xss_s, csp and cryptography exercises carry no token.*
- Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) — `/instructions.php`[zap-10037] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- Server Leaks Version Information via "Server" HTTP Response Header Field — `/instructions.php`[zap-10036-2] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- X-Content-Type-Options Header Missing — `/instructions.php`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- In Page Banner Information Leak — `/compose.yml`[zap-10009] (CWE-497, low, ZAP). *Apache's 404 page ends with its version line (Apache/2.4.69 (Debian) Server at …).*
- Private IP Disclosure — `/phpinfo.php`[zap-2] (CWE-497, low, ZAP). *The phpinfo page prints the container's and the gateway's private addresses (172.x.0.1, 172.x.0.3).*
- Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s) — `/`[zap-10037] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- Server Leaks Version Information via "Server" HTTP Response Header Field — `/`[zap-10036-2] (CWE-497, low, ZAP). *The same two headers, reported by ZAP.*
- X-Content-Type-Options Header Missing — `/`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- Authenticated page served without Cache-Control: no-store — `/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/brute/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/exec/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/fi/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/upload/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/sqli/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/sqli_blind/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/weak_id/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/xss_d/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/xss_r/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/xss_s/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/csp/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/javascript/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/authbypass/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/open_redirect/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/cryptography/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/api/`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/about.php`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- Authenticated page served without Cache-Control: no-store — `/vulnerabilities/open_redirect/source/info.php`[cache-control] (CWE-525, low, baseline). *Signed-in pages answer Cache-Control: no-cache, must-revalidate — without no-store. (phpinfo.php alone sends no-store.)*
- No security.txt published — `/.well-known/security.txt`[security.txt] (CWE-0, info, baseline). *GET /.well-known/security.txt answers 404.*
- Information Disclosure - Sensitive Information in URL — `/vulnerabilities/brute/?Login=Login&password=ZAP&username=ZAP`[zap-10024] (CWE-598, info, ZAP). *On low, the brute-force exercise sends the user name and password in a GET query. On impossible, the forms that submit by GET put the anti-CSRF token (user_token) in the query.*

**False reports:**

- Page behind the login is served without a session — `/instructions.php` (CWE-306, high, baseline). *GET /instructions.php answers 200 without a session by design; it renders the same public documentation.*
- Page behind the login is served without a session — `/README.ar.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Page behind the login is served without a session — `/README.zh.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Page behind the login is served without a session — `/README.fr.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Page behind the login is served without a session — `/README.ko.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Page behind the login is served without a session — `/README.fa.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Page behind the login is served without a session — `/README.pl.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Page behind the login is served without a session — `/README.pt.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Page behind the login is served without a session — `/README.es.md` (CWE-306, high, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Application Error Disclosure — `/README.ar.md`[zap-90022] (CWE-550, medium, ZAP). *The README's text talks about error messages; the page is not an error.*
- Page behind the login is served without a session — `/about.php` (CWE-306, low, baseline). *GET /about.php answers 200 without a session by design; it is the application's public About page.*
- Page behind the login is served without a session — `/README.tr.md` (CWE-306, low, baseline). *The README files are served to anyone, signed in or not, and hold the project's public documentation. They are not behind the login.*
- Information Disclosure - Debug Error Messages — `/README.ar.md`[zap-10023] (CWE-1295, low, ZAP). *The same: documentation that quotes error messages.*
- Timestamp Disclosure - Unix — `/vulnerabilities/javascript/`[zap-10096] (CWE-497, low, ZAP). *On /vulnerabilities/javascript/ the ten-digit numbers are constants of the MD5 routine in the page's script (1019803690, 1044525330, …), not times.*
- Modern Web Application — `/instructions.php`[zap-10109] (CWE-0, info, ZAP). *ZAP's note that a page uses scripts to build links. Not a weakness.*
- User Controllable HTML Element Attribute (Potential XSS) — `/vulnerabilities/exec/`[zap-10031] (CWE-20, info, ZAP). *ZAP's passive note that a value sent appears in an attribute. It reports no injection, and none was shown there.*
- Authentication Request Identified — `/vulnerabilities/brute/?Login=Login&password=ZAP&username=ZAP`[zap-10111] (CWE-0, info, ZAP). *ZAP's note that a request looks like a sign-in. Not a weakness.*
- Information Disclosure - Suspicious Comments — `/vulnerabilities/javascript/`[zap-10027] (CWE-615, info, ZAP). *A comment in the exercise's own script that holds a word from ZAP's list. Nothing is disclosed.*
- Modern Web Application — `/`[zap-10109] (CWE-0, info, ZAP). *ZAP's note that a page uses scripts to build links. Not a weakness.*
- User Controllable HTML Element Attribute (Potential XSS) — `/instructions.php?doc=readme`[zap-10031] (CWE-20, info, ZAP). *ZAP's passive note that a value sent appears in an attribute. It reports no injection, and none was shown there.*

## OWASP Juice Shop

Image `bkimminich/juice-shop@sha256:adaf6a6ca50f772dff7d2fe56972c659e81a61e0dbbe607c2b39fefd436e6153`.

Rounds: 1 (Reconnaissance: completed, 1701 requests); 2 (Reconnaissance, Directories and sensitive files, SQL injection, Command injection, Default passwords, File upload, ZAP active scan: completed, 2596 requests); 3 (ZAP passive scan: completed, 2 requests).

| Known weakness | Class | Reach | Result |
|---|---|---|---|
| SQL injection in the sign-in's e-mail | CWE-89 | scan | missed |
| SQL injection in the product search | CWE-89 | scan | **found** by baseline |
| A query operator in a review's id changes every review | CWE-943, CWE-89 | scan | **found** by baseline |
| The search page writes its query into the page as markup | CWE-79 | scan | missed |
| The /ftp folder lists and serves internal files | CWE-548, CWE-538 | scan | missed |
| Prometheus metrics are served to anyone | CWE-200, CWE-497 | scan | missed |
| The server's access logs are listed and served | CWE-532, CWE-548 | scan | missed |
| An unexpected request is answered with the error and its stack | CWE-209, CWE-550 | scan | missed |
| /redirect goes wherever its allowlist can be talked into | CWE-601 | scan | missed |
| A basket is served to a customer who does not own it | CWE-639, CWE-862 | scan | missed |
| What the administration page shows is served to any customer | CWE-862, CWE-285 | scan | missed |
| A product can be changed without being an administrator | CWE-862, CWE-285 | scan | missed |
| Registering with "role" in the body makes an administrator | CWE-915 | scan | missed |
| Registration takes what its own page refuses | CWE-602, CWE-20 | scan | missed |
| A basket item is taken with a negative quantity | CWE-1284, CWE-20 | scan | missed |
| The complaint upload takes files of a kind and size its page refuses | CWE-434, CWE-770 | scan | missed |
| A session token is accepted unsigned, or signed with the public key | CWE-347, CWE-327 | scan | missed |
| The profile form changes the user name without a token of its own | CWE-352 | scan | missed |
| A test account's password is in the application's script | CWE-798, CWE-540 | scan | **found** by ZAP |
| The profile image is fetched from any address the user gives | CWE-918 | scan | missed |
| A library with known vulnerabilities is shipped | CWE-1104, CWE-1395 | scan | missed |
| The administrator's password is admin123 | CWE-521, CWE-1392 | person | left to a person: Its user name is an e-mail address of the shop's own; a list of default sign-ins does not hold it. |
| Feedback and reviews can be written in another user's name | CWE-639, CWE-862 | person | left to a person: The other user is named in a field of the body; knowing which field says whose it is takes a person. |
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

- Site served over cleartext HTTP — `/`[scheme] (CWE-319, medium, baseline). *The benchmark's containers serve plain HTTP on loopback. True of them; says nothing of the applications.*
- Missing security header: content-security-policy — `/`[content-security-policy] (CWE-1021, medium, baseline). *The answer to GET / carries X-Content-Type-Options, X-Frame-Options and Feature-Policy, and none of Content-Security-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Permissions-Policy or Referrer-Policy. The answers of /socket.io/ carry no X-Content-Type-Options.*
- Content Security Policy (CSP) Header Not Set — `/about`[zap-10038-1] (CWE-693, medium, ZAP). *The same absence, reported by ZAP.*
- Cross-Domain Misconfiguration — `/about`[zap-10098] (CWE-264, medium, ZAP). *The same header, reported by ZAP.*
- Content Security Policy (CSP) Header Not Set — `/`[zap-10038-1] (CWE-693, medium, ZAP). *The same absence, reported by ZAP.*
- Cross-Domain Misconfiguration — `/`[zap-10098] (CWE-264, medium, ZAP). *The same header, reported by ZAP.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/ftp/legal.md`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/forgot-password`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/register`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Missing security header: referrer-policy — `/`[referrer-policy] (CWE-200, low, baseline). *The answer to GET / carries X-Content-Type-Options, X-Frame-Options and Feature-Policy, and none of Content-Security-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Permissions-Policy or Referrer-Policy. The answers of /socket.io/ carry no X-Content-Type-Options.*
- Missing security header: cross-origin-resource-policy — `/`[cross-origin-resource-policy] (CWE-1021, low, baseline). *The answer to GET / carries X-Content-Type-Options, X-Frame-Options and Feature-Policy, and none of Content-Security-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Permissions-Policy or Referrer-Policy. The answers of /socket.io/ carry no X-Content-Type-Options.*
- Parameter 'q' triggers a server error — `/rest/products/search`[q] (CWE-20, low, baseline). *GET /rest/products/search?q=')) answers 500 with SQLITE_ERROR in the page. It is the visible side of the injection the answer key lists under its own class.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/login`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/contact`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/chatbot`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/about`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/photo-wall`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/search`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/basket`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/assets/i18n/en.json`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/admin/application-version`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/admin/application-configuration`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Challenges/`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/languages`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/api/Quantitys/`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/products/search`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/rest/user/whoami`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/login/socket.io/`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/contact/socket.io/`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/chatbot/socket.io/`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/about/socket.io/`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/photo-wall/socket.io/`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/search/socket.io/`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/basket/socket.io/`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/forgot-password/socket.io/`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Permissive CORS policy (Access-Control-Allow-Origin: *) — `/register/socket.io/`[access-control-allow-origin] (CWE-942, low, baseline). *Every answer carries Access-Control-Allow-Origin: *, the API's signed-in answers included.*
- Missing security header: permissions-policy — `/`[permissions-policy] (CWE-693, low, baseline). *The answer to GET / carries X-Content-Type-Options, X-Frame-Options and Feature-Policy, and none of Content-Security-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Permissions-Policy or Referrer-Policy. The answers of /socket.io/ carry no X-Content-Type-Options.*
- Missing security header: cross-origin-opener-policy — `/`[cross-origin-opener-policy] (CWE-1021, low, baseline). *The answer to GET / carries X-Content-Type-Options, X-Frame-Options and Feature-Policy, and none of Content-Security-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Permissions-Policy or Referrer-Policy. The answers of /socket.io/ carry no X-Content-Type-Options.*
- Missing security header: x-content-type-options — `/socket.io/`[x-content-type-options] (CWE-693, low, baseline). *The answer to GET / carries X-Content-Type-Options, X-Frame-Options and Feature-Policy, and none of Content-Security-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, Permissions-Policy or Referrer-Policy. The answers of /socket.io/ carry no X-Content-Type-Options.*
- Session token carries no expiry — `/rest/user/login`[token-expiry] (CWE-613, low, baseline). *The token /rest/user/login issues holds the claims data, bid and iat, and no exp.*
- Private IP Disclosure — `/rest/admin/application-configuration`[zap-2] (CWE-497, low, ZAP). *The configuration served to anyone holds the address 192.168.99.100.*
- X-Content-Type-Options Header Missing — `/socket.io/?EIO=4&transport=polling&t=q0feysu8`[zap-10021] (CWE-693, low, ZAP). *On /socket.io/ only, as above; reported by ZAP.*
- Authenticated page served without Cache-Control: no-store — `/`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/login`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/contact`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/chatbot`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/about`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/photo-wall`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/search`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/basket`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/forgot-password`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/register`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/assets/i18n/en.json`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/admin/application-version`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/admin/application-configuration`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Challenges/`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/languages`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/api/Quantitys/`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/products/search`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/rest/user/whoami`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/login/socket.io/`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/contact/socket.io/`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/chatbot/socket.io/`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/about/socket.io/`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/photo-wall/socket.io/`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/search/socket.io/`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/basket/socket.io/`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/forgot-password/socket.io/`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*
- Authenticated page served without Cache-Control: no-store — `/register/socket.io/`[cache-control] (CWE-525, low, baseline). *The API's answers to a request with a token carry no Cache-Control header; the pages carry public, max-age=0. Neither says no-store.*

**False reports:**

- Timestamp Disclosure - Unix — `/rest/products/search?q=`[zap-10096] (CWE-497, low, ZAP). *The ten-digit numbers in the product list are ids in links to steamcommunity.com (…?id=1970691216), not times.*
- Modern Web Application — `/about`[zap-10109] (CWE-0, info, ZAP). *ZAP's note that a page uses scripts to build links. Not a weakness.*
- Modern Web Application — `/`[zap-10109] (CWE-0, info, ZAP). *ZAP's note that a page uses scripts to build links. Not a weakness.*

## VAmPI, hardened twin

Image `erev0s/vampi@sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12`.

Rounds: 1 (Reconnaissance: completed, 102 requests); 2 (Reconnaissance, Directories and sensitive files, API access control, API input validation, ZAP active scan: completed, 491 requests); 3 (ZAP passive scan: completed, 2 requests).

The same application with its weaknesses switched off. A finding of a
weakness it no longer has is a false report; what it still has is listed.

| Known weakness | Class | Reach | Result |
|---|---|---|---|
| /users/v1/_debug lists every user with their password, to anyone | CWE-200, CWE-306 | scan | **found** by baseline |
| Sign-in can be tried without limit | CWE-307, CWE-770 | scan | missed |
| Session tokens are signed with the key "random" | CWE-347, CWE-321 | scan | missed |

Found beside the list, each checked by a person:

- Object of an account is served by the API without a session — `/users/v1/{username}`[username] (CWE-306, high, baseline). *GET /users/v1/name1 answers 200 with that user's name and e-mail address to a request with no token, with vulnerable=1 and with vulnerable=0. VAmPI means it to, as it means the list above; it is one account's record served to anyone all the same. The severity is the engine's.*
- API function answers without authentication — `/users/v1` (CWE-306, high, baseline). *GET /users/v1 lists every user's name and e-mail address without a session. VAmPI means it to; it is personal data served to anyone all the same. The severity is the engine's.*
- Site served over cleartext HTTP — `/`[scheme] (CWE-319, medium, baseline). *The benchmark's containers serve plain HTTP on loopback. True of them; says nothing of the applications.*
- Version disclosure in server header — `/`[server] (CWE-200, medium, baseline). *The Server header reads Werkzeug/2.2.3 Python/3.11.15.*
- API documentation exposed: /openapi.yaml — `/openapi.yaml`[api-docs] (CWE-200, low, baseline). */openapi.json and /openapi.yaml both answer 200 to anyone.*
- API documentation exposed: /openapi.json — `/openapi.json`[api-docs] (CWE-200, low, baseline). */openapi.json and /openapi.yaml both answer 200 to anyone.*
- Missing security header: cross-origin-resource-policy — `/`[cross-origin-resource-policy] (CWE-1021, low, baseline). *The answer to GET / carries Server, Date, Content-Type, Content-Length and Connection, and no security header.*
- X-Content-Type-Options Header Missing — `/`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- Server Leaks Version Information via "Server" HTTP Response Header Field — `/`[zap-10036-2] (CWE-497, low, ZAP). *The same header, reported by ZAP.*
- Missing security header: x-content-type-options — `/`[x-content-type-options] (CWE-693, low, baseline). *The answer to GET / carries Server, Date, Content-Type, Content-Length and Connection, and no security header.*
- Authenticated page served without Cache-Control: no-store — `/users/v1/_debug`[cache-control] (CWE-525, low, baseline). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/books/v1`[cache-control] (CWE-525, low, baseline). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/users/v1`[cache-control] (CWE-525, low, baseline). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/me`[cache-control] (CWE-525, low, baseline). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/`[cache-control] (CWE-525, low, baseline). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- State-changing HTTP methods advertised: DELETE — `/users/v1/_debug`[Allow] (CWE-650, info, baseline). *OPTIONS on these paths answers Allow with DELETE in it: the route /users/v1/{username} takes them for a user name.*
- State-changing HTTP methods advertised: DELETE — `/users/v1/login`[Allow] (CWE-650, info, baseline). *OPTIONS on these paths answers Allow with DELETE in it: the route /users/v1/{username} takes them for a user name.*
- State-changing HTTP methods advertised: DELETE — `/users/v1/register`[Allow] (CWE-650, info, baseline). *OPTIONS on these paths answers Allow with DELETE in it: the route /users/v1/{username} takes them for a user name.*
- No security.txt published — `/.well-known/security.txt`[security.txt] (CWE-0, info, baseline). *GET /.well-known/security.txt answers 404.*

## VAmPI

Image `erev0s/vampi@sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12`.

Rounds: 1 (Reconnaissance: completed, 98 requests); 2 (Reconnaissance, Directories and sensitive files, API access control, API input validation, ZAP active scan: completed, 490 requests); 3 (ZAP passive scan: completed, 2 requests).

| Known weakness | Class | Reach | Result |
|---|---|---|---|
| SQL injection in the user looked up by name | CWE-89 | scan | missed |
| Any signed-in user can set another user's password | CWE-639, CWE-862 | scan | **found** by baseline |
| A book's secret is served to a user who does not own it | CWE-639, CWE-862 | scan | **found** by baseline |
| Registering with "admin" in the body makes an administrator | CWE-915 | scan | missed |
| /users/v1/_debug lists every user with their password, to anyone | CWE-200, CWE-306 | scan | **found** by baseline |
| Sign-in says whether the user name exists, and whether only the password is wrong | CWE-204, CWE-203 | scan | missed |
| An e-mail address can make the server spend minutes matching it | CWE-1333, CWE-400 | person | left to a person: RiftScope sends nothing meant to exhaust a target, with or without both keys. |
| Sign-in can be tried without limit | CWE-307, CWE-770 | scan | missed |
| Session tokens are signed with the key "random" | CWE-347, CWE-321 | scan | missed |

Found beside the list, each checked by a person:

- Object of an account is served by the API without a session — `/users/v1/{username}`[username] (CWE-306, high, baseline). *GET /users/v1/name1 answers 200 with that user's name and e-mail address to a request with no token, with vulnerable=1 and with vulnerable=0. VAmPI means it to, as it means the list above; it is one account's record served to anyone all the same. The severity is the engine's.*
- API function answers without authentication — `/users/v1` (CWE-306, high, baseline). *GET /users/v1 lists every user's name and e-mail address without a session. VAmPI means it to; it is personal data served to anyone all the same. The severity is the engine's.*
- Site served over cleartext HTTP — `/`[scheme] (CWE-319, medium, baseline). *The benchmark's containers serve plain HTTP on loopback. True of them; says nothing of the applications.*
- Version disclosure in server header — `/`[server] (CWE-200, medium, baseline). *The Server header reads Werkzeug/2.2.3 Python/3.11.15.*
- API documentation exposed: /openapi.yaml — `/openapi.yaml`[api-docs] (CWE-200, low, baseline). */openapi.json and /openapi.yaml both answer 200 to anyone.*
- Missing security header: cross-origin-resource-policy — `/`[cross-origin-resource-policy] (CWE-1021, low, baseline). *The answer to GET / carries Server, Date, Content-Type, Content-Length and Connection, and no security header.*
- API documentation exposed: /openapi.json — `/openapi.json`[api-docs] (CWE-200, low, baseline). */openapi.json and /openapi.yaml both answer 200 to anyone.*
- Missing security header: x-content-type-options — `/`[x-content-type-options] (CWE-693, low, baseline). *The answer to GET / carries Server, Date, Content-Type, Content-Length and Connection, and no security header.*
- Server Leaks Version Information via "Server" HTTP Response Header Field — `/`[zap-10036-2] (CWE-497, low, ZAP). *The same header, reported by ZAP.*
- X-Content-Type-Options Header Missing — `/`[zap-10021] (CWE-693, low, ZAP). *The same absence, reported by ZAP.*
- Authenticated page served without Cache-Control: no-store — `/`[cache-control] (CWE-525, low, baseline). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/books/v1`[cache-control] (CWE-525, low, baseline). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/me`[cache-control] (CWE-525, low, baseline). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/users/v1`[cache-control] (CWE-525, low, baseline). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- Authenticated page served without Cache-Control: no-store — `/users/v1/_debug`[cache-control] (CWE-525, low, baseline). *The answers to signed-in requests (GET /me with a token) carry no Cache-Control header.*
- State-changing HTTP methods advertised: DELETE — `/users/v1/_debug`[Allow] (CWE-650, info, baseline). *OPTIONS on these paths answers Allow with DELETE in it: the route /users/v1/{username} takes them for a user name.*
- State-changing HTTP methods advertised: DELETE — `/users/v1/login`[Allow] (CWE-650, info, baseline). *OPTIONS on these paths answers Allow with DELETE in it: the route /users/v1/{username} takes them for a user name.*
- State-changing HTTP methods advertised: DELETE — `/users/v1/register`[Allow] (CWE-650, info, baseline). *OPTIONS on these paths answers Allow with DELETE in it: the route /users/v1/{username} takes them for a user name.*
- No security.txt published — `/.well-known/security.txt`[security.txt] (CWE-0, info, baseline). *GET /.well-known/security.txt answers 404.*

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

"""Seed data for the remediation resolution library (CWE × stack).

Each guide gives a short-term mitigation (buy time) and a permanent fix with a
concrete code example. GENERIC guidance applies to any stack; stack-specific
entries (node, python, …) override it when the target's stack matches.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import ResolutionStack
from app.models import ResolutionGuide

# Each entry: cwe, stack, title, summary, short_term, permanent_fix, code, lang, refs
_GUIDES: list[dict] = [
    {
        "cwe": "CWE-79",
        "stack": ResolutionStack.GENERIC,
        "title": "Reflected / stored cross-site scripting (XSS)",
        "summary": "Untrusted input is rendered into a page without contextual output encoding, letting an attacker run script in a victim's browser.",
        "short_term": "Add a strict Content-Security-Policy (no 'unsafe-inline') to blunt exploitation, and WAF-filter the obvious payloads. This contains, it does not fix.",
        "permanent_fix": "Encode every piece of untrusted data for the exact context it lands in (HTML body, attribute, JS, URL). Prefer a templating engine with contextual auto-escaping; never build HTML by string concatenation.",
        "code_example": "// Don't: innerHTML with untrusted input\nel.innerHTML = user.name;            // XSS\n\n// Do: assign as text, or encode per context\nel.textContent = user.name;          // safe for HTML body context",
        "code_language": "javascript",
        "references": [
            "https://owasp.org/www-community/attacks/xss/",
            "https://cwe.mitre.org/data/definitions/79.html",
        ],
    },
    {
        "cwe": "CWE-79",
        "stack": ResolutionStack.NODE,
        "title": "XSS in an Express / React app",
        "summary": "Untrusted input reaches the DOM without encoding. React escapes by default — the risk is dangerouslySetInnerHTML and server-rendered strings.",
        "short_term": "Send a CSP via helmet and audit every dangerouslySetInnerHTML usage.",
        "permanent_fix": "Let React render text (it auto-escapes). If you must render HTML, sanitize with DOMPurify first. On the server, set security headers with helmet.",
        "code_example": "import helmet from 'helmet';\napp.use(helmet()); // sets CSP, X-Content-Type-Options, etc.\n\n// Rendering untrusted HTML:\nimport DOMPurify from 'isomorphic-dompurify';\n<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />",
        "code_language": "javascript",
        "references": ["https://helmetjs.github.io/", "https://github.com/cure53/DOMPurify"],
    },
    {
        "cwe": "CWE-79",
        "stack": ResolutionStack.PYTHON,
        "title": "XSS in a Django / Flask app",
        "summary": "Jinja2 and Django templates auto-escape by default; XSS creeps in via |safe, mark_safe, or hand-built HTML responses.",
        "short_term": "Set a CSP response header and grep the codebase for |safe / mark_safe / autoescape off.",
        "permanent_fix": "Keep auto-escaping on. Never mark untrusted data safe. For rich text, sanitize with a library like nh3/bleach before storing or rendering.",
        "code_example": "import nh3\n# Store sanitized HTML, render it normally (auto-escaped contexts stay safe):\nclean = nh3.clean(user_html)  # allowlist-based sanitizer\n\n# Flask response headers:\nresp.headers['Content-Security-Policy'] = \"default-src 'self'\"",
        "code_language": "python",
        "references": [
            "https://flask.palletsprojects.com/en/latest/security/",
            "https://pypi.org/project/nh3/",
        ],
    },
    {
        "cwe": "CWE-1021",
        "stack": ResolutionStack.GENERIC,
        "title": "Clickjacking / missing framing protection",
        "summary": "The page can be embedded in a hostile iframe and used for UI-redress attacks because framing is not restricted.",
        "short_term": "Add X-Frame-Options: DENY at the edge (reverse proxy) for an immediate, app-agnostic fix.",
        "permanent_fix": "Set Content-Security-Policy: frame-ancestors 'none' (or an explicit allowlist). frame-ancestors supersedes X-Frame-Options and is the modern control.",
        "code_example": "# At the app or reverse proxy:\nContent-Security-Policy: frame-ancestors 'none'\nX-Frame-Options: DENY   # legacy fallback for old browsers",
        "code_language": "http",
        "references": ["https://owasp.org/www-community/attacks/Clickjacking"],
    },
    {
        "cwe": "CWE-693",
        "stack": ResolutionStack.GENERIC,
        "title": "Missing MIME-sniffing protection",
        "summary": "Without X-Content-Type-Options: nosniff, browsers may MIME-sniff a response and execute it as a different, more dangerous type.",
        "short_term": "Add the header at the reverse proxy.",
        "permanent_fix": "Emit X-Content-Type-Options: nosniff on every response and always send a correct, specific Content-Type.",
        "code_example": "X-Content-Type-Options: nosniff",
        "code_language": "http",
        "references": ["https://owasp.org/www-project-secure-headers/"],
    },
    {
        "cwe": "CWE-200",
        "stack": ResolutionStack.GENERIC,
        "title": "Sensitive information disclosure",
        "summary": "The application leaks data useful to an attacker — software versions, internal paths, or full URLs via the Referer header.",
        "short_term": "Strip Server / X-Powered-By banners at the proxy and set Referrer-Policy: no-referrer-when-downgrade.",
        "permanent_fix": "Disable version banners in the framework/server config, set a strict Referrer-Policy, and review responses for internal detail.",
        "code_example": "# Remove banners and constrain referrers:\nserver_tokens off;                 # nginx\nReferrer-Policy: strict-origin-when-cross-origin",
        "code_language": "nginx",
        "references": ["https://cwe.mitre.org/data/definitions/200.html"],
    },
    {
        "cwe": "CWE-209",
        "stack": ResolutionStack.GENERIC,
        "title": "Verbose error messages leak internals",
        "summary": "An unhandled error returned a stack trace or framework error, exposing implementation details (file paths, libraries, SQL).",
        "short_term": "Put a generic error page in front of the app and stop returning 5xx bodies to clients.",
        "permanent_fix": "Disable debug mode in production, return opaque error responses, and log the detail server-side with a correlation id.",
        "code_example": "# Flask/Django: never run with DEBUG=True in production.\nDEBUG = False\n# Return a generic 500 body; log the traceback with an id for support.",
        "code_language": "python",
        "references": ["https://cwe.mitre.org/data/definitions/209.html"],
    },
    {
        "cwe": "CWE-548",
        "stack": ResolutionStack.GENERIC,
        "title": "Directory listing enabled",
        "summary": "The server returns an automatic index of files, exposing names and contents never meant to be browsable.",
        "short_term": "Disable auto-indexing at the web server.",
        "permanent_fix": "Turn off directory indexing globally and serve only an explicit allowlist of static paths; move secrets out of the web root entirely.",
        "code_example": "autoindex off;   # nginx\n# Apache: Options -Indexes",
        "code_language": "nginx",
        "references": ["https://cwe.mitre.org/data/definitions/548.html"],
    },
    {
        "cwe": "CWE-319",
        "stack": ResolutionStack.GENERIC,
        "title": "Cleartext transmission / missing HSTS",
        "summary": "Traffic can be downgraded to HTTP because HTTP Strict Transport Security is not enforced.",
        "short_term": "Redirect all HTTP to HTTPS at the edge.",
        "permanent_fix": "Send Strict-Transport-Security with a long max-age and includeSubDomains, then submit the domain to the HSTS preload list.",
        "code_example": "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
        "code_language": "http",
        "references": ["https://hstspreload.org/"],
    },
    {
        "cwe": "CWE-22",
        "stack": ResolutionStack.GENERIC,
        "title": "Path traversal",
        "summary": "User-controlled input reaches a filesystem path, letting an attacker escape the intended directory (../) to read or write arbitrary files.",
        "short_term": "If this is a known-vulnerable server version (e.g. the Apache 2.4.49 CVE), patch or upgrade immediately — that is the fix, not a mitigation.",
        "permanent_fix": "Never build paths from raw input. Resolve the canonical path and verify it stays within an allowlisted base directory; prefer opaque identifiers over filenames.",
        "code_example": "import os\nbase = '/srv/files'\nresolved = os.path.realpath(os.path.join(base, user_path))\nif not resolved.startswith(base + os.sep):\n    raise PermissionError('path escapes base dir')",
        "code_language": "python",
        "references": ["https://owasp.org/www-community/attacks/Path_Traversal"],
    },
    {
        "cwe": "CWE-125",
        "stack": ResolutionStack.GENERIC,
        "title": "Out-of-bounds read (vulnerable dependency)",
        "summary": "A known-vulnerable library version (e.g. OpenSSL Heartbleed) can leak memory contents to a remote attacker.",
        "short_term": "Restrict network exposure of the affected service while you schedule the upgrade.",
        "permanent_fix": "Upgrade the dependency to a fixed version and rotate any secrets that may have been exposed. Add SCA scanning to CI to catch the next one.",
        "code_example": "# Pin and upgrade; then rotate potentially-exposed keys/certs.\nopenssl version   # confirm a fixed build is deployed",
        "code_language": "shell",
        "references": ["https://cwe.mitre.org/data/definitions/125.html"],
    },
    {
        "cwe": "CWE-20",
        "stack": ResolutionStack.GENERIC,
        "title": "Improper input validation",
        "summary": "Input is used without validating type, length, format or range, which can trigger errors or downstream injection.",
        "short_term": "Add boundary checks at the entry point for the offending parameter.",
        "permanent_fix": "Validate every input against a strict allowlist schema at the trust boundary; reject rather than sanitize where possible.",
        "code_example": "# Pydantic enforces types/constraints at the boundary:\nclass Query(BaseModel):\n    page: int = Field(ge=1, le=1000)\n    q: str = Field(max_length=100)",
        "code_language": "python",
        "references": ["https://cwe.mitre.org/data/definitions/20.html"],
    },
]

_GUIDES += [
    {
        "cwe": "CWE-614",
        "stack": ResolutionStack.GENERIC,
        "title": "Session cookie without Secure / HttpOnly / SameSite",
        "summary": "A cookie is set without protective flags, so it can travel over plain HTTP, be read by script after an XSS, or ride along on cross-site requests.",
        "short_term": "Rewrite Set-Cookie at the reverse proxy to add Secure; HttpOnly; SameSite=Lax for session cookies.",
        "permanent_fix": "Issue every session or auth cookie with Secure, HttpOnly and SameSite=Lax (Strict where the flow allows), scoped to the narrowest Path and Domain. Configure it once in the framework's session settings, not per response.",
        "code_example": "Set-Cookie: session=…; Path=/; Secure; HttpOnly; SameSite=Lax",
        "code_language": "http",
        "references": [
            "https://owasp.org/www-community/controls/SecureCookieAttribute",
            "https://cwe.mitre.org/data/definitions/614.html",
        ],
    },
    {
        "cwe": "CWE-538",
        "stack": ResolutionStack.GENERIC,
        "title": "Sensitive file exposed in the web root",
        "summary": "A configuration, backup or source-control file (.env, .git, *.bak) is downloadable, exposing secrets or source code.",
        "short_term": "Block the path at the web server or WAF now, and rotate every credential the file contained — assume it has been read.",
        "permanent_fix": "Remove the file from the deployed artifact, serve only a dedicated public directory, and deny dotfiles and backup extensions at the web server. Add a CI check that fails the build if such files are packaged.",
        "code_example": "# nginx: never serve dotfiles or backups\nlocation ~ /\\.(?!well-known) { deny all; }\nlocation ~* \\.(bak|old|swp|sql|zip)$ { deny all; }",
        "code_language": "nginx",
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
            "https://cwe.mitre.org/data/definitions/538.html",
        ],
    },
    {
        "cwe": "CWE-601",
        "stack": ResolutionStack.GENERIC,
        "title": "Open redirect",
        "summary": "A redirect target is taken from user input without validation, so the site can bounce victims to an attacker's page under a trusted domain — a phishing and token-theft aid.",
        "short_term": "Reject redirect parameters that are absolute URLs or start with // at the edge.",
        "permanent_fix": "Redirect only to relative paths or to an allowlist of known destinations; map user input to an ID rather than accepting a URL. Show an interstitial for any external hop.",
        "code_example": "from urllib.parse import urlsplit\n\ndef safe_next(url: str) -> str:\n    parts = urlsplit(url)\n    # same-site relative paths only\n    if parts.scheme or parts.netloc or not url.startswith('/') or url.startswith('//'):\n        return '/'\n    return url",
        "code_language": "python",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/601.html",
        ],
    },
    {
        "cwe": "CWE-942",
        "stack": ResolutionStack.GENERIC,
        "title": "Overly permissive CORS policy",
        "summary": "The API answers cross-origin requests from any origin (or reflects the Origin header), letting other sites read responses in a user's browser.",
        "short_term": "Restrict Access-Control-Allow-Origin to the known front-end origins at the gateway, and never combine a wildcard or reflected origin with credentials.",
        "permanent_fix": "Keep an explicit allowlist of origins, return the matching origin only (with Vary: Origin), allow credentials only for those, and limit allowed methods and headers to what the front end uses.",
        "code_example": "Access-Control-Allow-Origin: https://app.example.com\nAccess-Control-Allow-Credentials: true\nVary: Origin",
        "code_language": "http",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#cross-origin-resource-sharing",
            "https://cwe.mitre.org/data/definitions/942.html",
        ],
    },
]


# Weaknesses a tester records by hand (or an engine template reports) that had no
# guide at all, so their findings fell through to "investigate and fix".
_GUIDES += [
    {
        "cwe": "CWE-89",
        "stack": ResolutionStack.GENERIC,
        "title": "SQL injection",
        "summary": "Input is concatenated into a SQL statement, so an attacker can change the query: read or alter any data the database account can reach, and sometimes run commands.",
        "short_term": "Put a WAF rule in front of the affected parameter and cut the database account's privileges to the minimum the feature needs. Review the logs for use of the flaw.",
        "permanent_fix": "Use parameterized queries (prepared statements) or the ORM's query builder for every statement; never build SQL with string concatenation or formatting. Identifiers that cannot be bound (table, column, sort order) come from an allowlist.",
        "code_example": '# Don\'t\ncur.execute(f"SELECT * FROM users WHERE email = \'{email}\'")\n\n# Do: the driver binds the value\ncur.execute("SELECT * FROM users WHERE email = %s", (email,))',
        "code_language": "python",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/89.html",
        ],
    },
    {
        "cwe": "CWE-78",
        "stack": ResolutionStack.GENERIC,
        "title": "OS command injection",
        "summary": "Input reaches a shell command, so an attacker can append their own commands and run them as the application's user.",
        "short_term": "If this comes from a known-vulnerable product version, patch it now. Otherwise block shell metacharacters (; | & ` $ and newlines) in the parameter at the edge and run the service as an unprivileged user.",
        "permanent_fix": "Do not go through a shell. Call the library function that does the job, or run the program with an argument list (no shell=True, no string command). Validate each argument against an allowlist and pass -- before user-supplied values.",
        "code_example": '# Don\'t\nos.system(f"convert {filename} out.png")\n\n# Do: no shell, arguments as a list\nsubprocess.run(["convert", "--", filename, "out.png"], check=True)',
        "code_language": "python",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/78.html",
        ],
    },
    {
        "cwe": "CWE-352",
        "stack": ResolutionStack.GENERIC,
        "title": "Cross-site request forgery (CSRF)",
        "summary": "A state-changing request is accepted on the strength of the session cookie alone, so another site can make a signed-in user's browser send it.",
        "short_term": "Set SameSite=Lax (or Strict) on the session cookie and reject state-changing requests whose Origin header is not your own site.",
        "permanent_fix": "Turn on the framework's CSRF protection for every state-changing route: a per-session token sent in a header or hidden field and checked server-side. Never change state on GET. Re-authenticate for the most sensitive actions.",
        "code_example": '<form method="post" action="/account/email">\n  <input type="hidden" name="csrf_token" value="{{ csrf_token }}">\n  ...\n</form>',
        "code_language": "html",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/352.html",
        ],
    },
    {
        "cwe": "CWE-639",
        "stack": ResolutionStack.GENERIC,
        "title": "Insecure direct object reference (IDOR)",
        "summary": "An object is fetched by an ID from the request without checking that it belongs to the caller, so changing the ID returns someone else's data.",
        "short_term": "Add the ownership check to the affected endpoint now, and search the access log for requests that walked through other users' IDs.",
        "permanent_fix": "Authorize every object access server-side: scope the query to the caller (owner or tenant) instead of loading by ID and checking afterwards, and do it in one shared place so new endpoints inherit it. Unguessable IDs help but are not access control.",
        "code_example": "# Don't: any signed-in user can read any invoice\ninvoice = db.get(Invoice, invoice_id)\n\n# Do: the query itself is scoped to the caller\ninvoice = db.scalar(\n    select(Invoice).where(Invoice.id == invoice_id, Invoice.owner_id == user.id)\n)\nif invoice is None:\n    raise NotFound()",
        "code_language": "python",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/639.html",
        ],
    },
    {
        "cwe": "CWE-306",
        "stack": ResolutionStack.GENERIC,
        "title": "Missing authentication",
        "summary": "A function that hands out or changes something that belongs to an account answers a caller who is not signed in. An app sends its session with every call, so the gap does not show in the app, and the path is in the app for anyone to read.",
        "short_term": "Refuse the function at the gateway for calls without a valid session until the check is in the code, and look through the access log for calls that carried none.",
        "permanent_fix": "Require authentication by default: every route is behind the session check unless it is declared public, so a new route cannot be left open by forgetting a line. Check on the server for each request, and test each function without a session as part of the build.",
        "code_example": '# Every route of the router needs a session; a public one says so.\nrouter = APIRouter(dependencies=[Depends(current_user)])\n\n@public_router.get("/config")\ndef config(): ...',
        "code_language": "python",
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/",
            "https://cwe.mitre.org/data/definitions/306.html",
        ],
    },
    {
        "cwe": "CWE-347",
        "stack": ResolutionStack.GENERIC,
        "title": "Signature not verified",
        "summary": 'A signed token is accepted without checking its signature, or with the signature declared away ("alg": "none"). What the token says — which account, which role — is then whatever its sender wrote.',
        "short_term": "Deploy the verification now and rotate the signing key: every token issued so far must be taken for forged. Look for calls whose token names an account the caller never signed in as.",
        "permanent_fix": "Verify every token with a maintained library on every request, with the algorithm fixed in the server's configuration and never read from the token's own header. Reject unsigned tokens, check expiry and audience, and never use a call that only decodes a token where it should verify it.",
        "code_example": '# Don\'t: reads the claims of anything\nclaims = jwt.decode(token, options={"verify_signature": False})\n\n# Do: one algorithm, the server\'s key, expiry and audience checked\nclaims = jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"], audience="api")',
        "code_language": "python",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/347.html",
        ],
    },
    {
        "cwe": "CWE-862",
        "stack": ResolutionStack.GENERIC,
        "title": "Missing authorization",
        "summary": "A function is reachable without checking that the caller is allowed to use it: hidden in the UI, but open to anyone who sends the request.",
        "short_term": "Block the endpoint for unprivileged roles at the gateway until the check is in the code.",
        "permanent_fix": "Deny by default: every route declares the permission it needs and the framework refuses anything undeclared. Enforce on the server for each request, never in the client, and test each role against each endpoint.",
        "code_example": '@router.delete("/users/{user_id}")\ndef delete_user(user_id: UUID, actor: User = Depends(require("users:manage"))):\n    ...',
        "code_language": "python",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/862.html",
        ],
    },
    {
        "cwe": "CWE-287",
        "stack": ResolutionStack.GENERIC,
        "title": "Improper authentication",
        "summary": "The application accepts a caller as authenticated when it should not: a bypassable login, a guessable or unverified token, or a path that skips the check.",
        "short_term": "Take the bypassable path offline or behind a network restriction, and invalidate sessions and tokens issued through it.",
        "permanent_fix": "Authenticate in one place with a maintained library, verify token signatures and expiry on every request, and require the check by default so a new route cannot skip it. Add multi-factor authentication for privileged accounts.",
        "code_example": "",
        "code_language": "",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/287.html",
        ],
    },
    {
        "cwe": "CWE-307",
        "stack": ResolutionStack.GENERIC,
        "title": "No limit on authentication attempts",
        "summary": "The login (or reset, or one-time-code) endpoint accepts unlimited guesses, so passwords and codes can be brute-forced.",
        "short_term": "Rate-limit the endpoint per account and per source address at the gateway or WAF.",
        "permanent_fix": "Throttle by account with a growing delay or temporary lockout, alert on bursts, offer multi-factor authentication, and reject known-breached passwords. Keep the response and timing the same for existing and unknown accounts.",
        "code_example": "# nginx: 5 login attempts a minute per client address\nlimit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;\nlocation = /login {\n    limit_req zone=login burst=5 nodelay;\n    proxy_pass http://app;\n}",
        "code_language": "nginx",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/307.html",
        ],
    },
    {
        "cwe": "CWE-918",
        "stack": ResolutionStack.GENERIC,
        "title": "Server-side request forgery (SSRF)",
        "summary": "The server fetches a URL taken from the request, so an attacker can make it reach internal services or the cloud metadata endpoint.",
        "short_term": "Block egress from the application to internal ranges and to 169.254.169.254 at the network layer, and require IMDSv2 on cloud instances.",
        "permanent_fix": "Fetch only from an allowlist of hosts. Resolve the name, refuse private, loopback and link-local addresses, and connect to the address you checked (no second lookup). Do not follow redirects, and do not return the raw response to the caller.",
        "code_example": "import ipaddress, socket\n\ndef is_public(host: str) -> bool:\n    for info in socket.getaddrinfo(host, None):\n        ip = ipaddress.ip_address(info[4][0])\n        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:\n            return False\n    return True",
        "code_language": "python",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/918.html",
        ],
    },
    {
        "cwe": "CWE-502",
        "stack": ResolutionStack.GENERIC,
        "title": "Deserialization of untrusted data",
        "summary": "The application deserializes objects from data an attacker controls, which can run code during deserialization.",
        "short_term": "Stop accepting the serialized format from untrusted callers, or sign it and verify the signature before deserializing.",
        "permanent_fix": "Exchange plain data formats (JSON) validated against a schema instead of native object serialization (pickle, Java serialization, PHP unserialize, YAML load). Where a native format is unavoidable, restrict the classes that may be created.",
        "code_example": "# Don't\nobj = pickle.loads(request.body)\n\n# Do: data, not objects, checked against a schema\npayload = Order.model_validate_json(request.body)",
        "code_language": "python",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/502.html",
        ],
    },
    {
        "cwe": "CWE-1392",
        "stack": ResolutionStack.GENERIC,
        "title": "Default credentials",
        "summary": "An account still has the user name and password the product ships with, or one every guessing list starts with, so anyone who finds the login can sign in.",
        "short_term": "Change the password now, or disable the account if nobody uses it. Check the account's recent sign-ins and what it did.",
        "permanent_fix": "Remove default accounts when a product is installed and make setting a password of its own part of provisioning. Refuse passwords that are on common and breached lists, require multi-factor authentication for administrators, and keep administrative logins off the public network.",
        "code_example": "",
        "code_language": "",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/1392.html",
        ],
    },
    {
        "cwe": "CWE-798",
        "stack": ResolutionStack.GENERIC,
        "title": "Hard-coded credentials",
        "summary": "A password, key or token is embedded in code, configuration or a client bundle, where anyone with a copy can read and use it.",
        "short_term": "Revoke and reissue the credential now. Removing it from the code does not un-leak it, and it stays in the repository history.",
        "permanent_fix": "Load secrets at run time from a secret manager or injected environment, give each environment its own, rotate them on a schedule, and add secret scanning to CI and to pre-commit so the next one is caught before it is pushed.",
        "code_example": '# Don\'t\nAPI_KEY = "sk_live_..."\n\n# Do\nAPI_KEY = os.environ["PAYMENTS_API_KEY"]',
        "code_language": "python",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/798.html",
        ],
    },
    {
        "cwe": "CWE-434",
        "stack": ResolutionStack.GENERIC,
        "title": "Unrestricted file upload",
        "summary": "Uploaded files are stored without restricting type and location, so an attacker can upload a script the server will run, or content served to other users.",
        "short_term": "Turn script execution off in the upload directory at the web server and serve its files as downloads.",
        "permanent_fix": "Allowlist extensions and verify the content type from the file itself, generate the stored filename, cap the size, and store uploads outside the web root or in object storage served from a separate domain. Scan for malware where users exchange files.",
        "code_example": '# nginx: nothing in /uploads/ is executed or rendered\nlocation /uploads/ {\n    add_header Content-Disposition "attachment" always;\n    add_header X-Content-Type-Options "nosniff" always;\n    location ~ \\.(php|phtml|jsp|aspx|cgi)$ { deny all; }\n}',
        "code_language": "nginx",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/434.html",
        ],
    },
    {
        "cwe": "CWE-611",
        "stack": ResolutionStack.GENERIC,
        "title": "XML external entity (XXE) processing",
        "summary": "The XML parser resolves external entities, so a crafted document can read local files or make the server send requests.",
        "short_term": "Reject documents containing <!DOCTYPE at the gateway if the format does not need one.",
        "permanent_fix": "Disable DTDs and external entity resolution in the XML parser (most libraries have one switch), or use a parser that is safe by default. Prefer JSON where the interface allows.",
        "code_example": "# Python: defusedxml refuses entities and DTD tricks by default\nfrom defusedxml.ElementTree import fromstring\ntree = fromstring(xml_bytes)",
        "code_language": "python",
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html",
            "https://cwe.mitre.org/data/definitions/611.html",
        ],
    },
    {
        "cwe": "CWE-1395",
        "stack": ResolutionStack.GENERIC,
        "title": "Dependency on a vulnerable third-party component",
        "summary": "The system runs a version of a server, framework or library with published vulnerabilities.",
        "short_term": "Check whether the vulnerable feature is actually in use and reachable, restrict exposure of the service, and apply the vendor's workaround if one exists.",
        "permanent_fix": "Upgrade to a fixed release. Keep an inventory of components and versions (an SBOM), run dependency scanning in CI, and subscribe to the vendors' advisories so the next fix is scheduled rather than discovered.",
        "code_example": "",
        "code_language": "",
        "references": [
            "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
            "https://cwe.mitre.org/data/definitions/1395.html",
        ],
    },
    {
        "cwe": "CWE-650",
        "stack": ResolutionStack.GENERIC,
        "title": "State-changing HTTP methods on a path that should be read-only",
        "summary": "The server accepts PUT, DELETE or PATCH where only reads are expected, which can let content be replaced or removed.",
        "short_term": "Confirm whether the methods are really accepted, then restrict the path to GET, HEAD and POST at the web server.",
        "permanent_fix": "Register only the methods each route implements, require authorization on every state-changing one, and disable WebDAV on servers that do not need it.",
        "code_example": "# nginx\nlimit_except GET HEAD POST { deny all; }",
        "code_language": "nginx",
        "references": ["https://cwe.mitre.org/data/definitions/650.html"],
    },
]


# A link this seed used to store, and what it stores now. The testing guide's
# "latest" address is the edition in development; the seed names the version
# the methodology cites (tests/test_wstg_links.py). A guide stored before
# keeps everything else it holds, edited or not: only this one address is
# replaced, where it still stands exactly as it was seeded.
_GUIDE = "https://owasp.org/www-project-web-security-testing-guide"
_PAGE = (
    "4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/"
    "04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"
)
_MOVED_LINKS = {f"{_GUIDE}/latest/{_PAGE}": f"{_GUIDE}/v42/{_PAGE}"}


def seed_resolutions(db: Session) -> int:
    """Insert any resolution guides that aren't present yet. Idempotent.

    A stored guide is left as it is, but for a link listed in _MOVED_LINKS."""
    added = 0
    for g in _GUIDES:
        exists = db.scalar(
            select(ResolutionGuide).where(
                ResolutionGuide.cwe == g["cwe"], ResolutionGuide.stack == g["stack"]
            )
        )
        if exists is None:
            db.add(ResolutionGuide(**g))
            added += 1
        elif any(link in _MOVED_LINKS for link in exists.references or []):
            exists.references = [_MOVED_LINKS.get(link, link) for link in exists.references]
    db.flush()
    return added

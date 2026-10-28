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
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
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


def seed_resolutions(db: Session) -> int:
    """Insert any resolution guides that aren't present yet. Idempotent."""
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
    if added:
        db.flush()
    return added

"""Configuration and code for the remediation playbooks, per technology stack.

Each table maps a stack (``ResolutionStack`` value) to ``(snippet, language)``;
``generic`` is the fallback and shows the web-server way (nginx / Apache), since
that works whatever the application is written in. Snippets are deliberately
short: enough to show where the setting lives, not a full configuration.
"""

from __future__ import annotations


def set_header_snippet(stack: str, name: str, value: str) -> tuple[str, str]:
    """Code that sends ``name: value`` on every response, and its language."""
    if stack == "node":
        return (
            "// Express middleware (helmet sets most security headers for you)\n"
            "app.use((req, res, next) => {\n"
            f'  res.setHeader("{name}", "{value}");\n'
            "  next();\n"
            "});",
            "javascript",
        )
    if stack == "python":
        return (
            "# Flask (in Django, set the same header in a middleware)\n"
            "@app.after_request\n"
            "def security_headers(resp):\n"
            f'    resp.headers["{name}"] = "{value}"\n'
            "    return resp",
            "python",
        )
    if stack == "java":
        return (
            "// Spring Security\n"
            "http.headers(h -> h.addHeaderWriter(\n"
            f'    new StaticHeadersWriter("{name}", "{value}")));',
            "java",
        )
    if stack == "dotnet":
        return (
            "// ASP.NET Core, before the endpoints are mapped\n"
            "app.Use(async (ctx, next) =>\n"
            "{\n"
            f'    ctx.Response.Headers["{name}"] = "{value}";\n'
            "    await next();\n"
            "});",
            "csharp",
        )
    if stack == "php":
        return (
            f'// Before any output (or set it in the web server instead)\nheader("{name}: {value}");',
            "php",
        )
    if stack == "go":
        return (
            "// net/http middleware\n"
            "func securityHeaders(next http.Handler) http.Handler {\n"
            "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
            f'\t\tw.Header().Set("{name}", "{value}")\n'
            "\t\tnext.ServeHTTP(w, r)\n"
            "\t})\n"
            "}",
            "go",
        )
    if stack == "ruby":
        return (
            "# config/application.rb (Rails)\n"
            f'config.action_dispatch.default_headers["{name}"] = "{value}"',
            "ruby",
        )
    return (
        f"{name}: {value}\n\n"
        "# nginx\n"
        f'add_header {name} "{value}" always;\n\n'
        "# Apache (mod_headers)\n"
        f'Header always set {name} "{value}"',
        "http",
    )


COOKIE: dict[str, tuple[str, str]] = {
    "generic": (
        "Set-Cookie: session=…; Path=/; Secure; HttpOnly; SameSite=Lax\n\n"
        "# nginx 1.19.3+, in front of the app\n"
        "proxy_cookie_flags ~ secure httponly samesite=lax;\n\n"
        "# Apache (mod_headers)\n"
        'Header always edit Set-Cookie "^(.*)$" "$1; Secure; HttpOnly; SameSite=Lax"',
        "http",
    ),
    "node": (
        "// express-session\n"
        "app.use(session({\n"
        "  secret: process.env.SESSION_SECRET,\n"
        '  cookie: { secure: true, httpOnly: true, sameSite: "lax" },\n'
        "}));\n"
        'app.set("trust proxy", 1); // so `secure` works behind a TLS-terminating proxy',
        "javascript",
    ),
    "python": (
        "# Django settings.py\n"
        "SESSION_COOKIE_SECURE = True\n"
        "SESSION_COOKIE_HTTPONLY = True\n"
        'SESSION_COOKIE_SAMESITE = "Lax"\n'
        "CSRF_COOKIE_SECURE = True\n\n"
        "# Flask\n"
        "app.config.update(\n"
        "    SESSION_COOKIE_SECURE=True,\n"
        "    SESSION_COOKIE_HTTPONLY=True,\n"
        '    SESSION_COOKIE_SAMESITE="Lax",\n'
        ")",
        "python",
    ),
    "java": (
        "# Spring Boot application.properties\n"
        "server.servlet.session.cookie.secure=true\n"
        "server.servlet.session.cookie.http-only=true\n"
        "server.servlet.session.cookie.same-site=lax",
        "properties",
    ),
    "dotnet": (
        "// ASP.NET Core\n"
        "builder.Services.ConfigureApplicationCookie(o =>\n"
        "{\n"
        "    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;\n"
        "    o.Cookie.HttpOnly = true;\n"
        "    o.Cookie.SameSite = SameSiteMode.Lax;\n"
        "});",
        "csharp",
    ),
    "php": (
        "; php.ini\n"
        "session.cookie_secure = 1\n"
        "session.cookie_httponly = 1\n"
        "session.cookie_samesite = Lax",
        "ini",
    ),
    "go": (
        "http.SetCookie(w, &http.Cookie{\n"
        '\tName:     "session",\n'
        "\tValue:    token,\n"
        '\tPath:     "/",\n'
        "\tSecure:   true,\n"
        "\tHttpOnly: true,\n"
        "\tSameSite: http.SameSiteLaxMode,\n"
        "})",
        "go",
    ),
    "ruby": (
        "# config/initializers/session_store.rb (Rails)\n"
        "Rails.application.config.session_store :cookie_store,\n"
        '  key: "_app_session", secure: true, httponly: true, same_site: :lax',
        "ruby",
    ),
}

CORS: dict[str, tuple[str, str]] = {
    "generic": (
        "# nginx: answer only origins on the list\n"
        "map $http_origin $cors_origin {\n"
        '    default "";\n'
        '    "https://app.example.com" $http_origin;\n'
        "}\n"
        "add_header Access-Control-Allow-Origin $cors_origin always;\n"
        "add_header Vary Origin always;",
        "nginx",
    ),
    "node": (
        'import cors from "cors";\n'
        "app.use(cors({\n"
        '  origin: ["https://app.example.com"], // exact origins, never true or a regex on the host\n'
        "  credentials: true,\n"
        "}));",
        "javascript",
    ),
    "python": (
        "# Django (django-cors-headers)\n"
        'CORS_ALLOWED_ORIGINS = ["https://app.example.com"]\n'
        "CORS_ALLOW_CREDENTIALS = True\n\n"
        "# Flask (flask-cors)\n"
        'CORS(app, origins=["https://app.example.com"], supports_credentials=True)',
        "python",
    ),
    "java": (
        "// Spring\n"
        "CorsConfiguration cors = new CorsConfiguration();\n"
        'cors.setAllowedOrigins(List.of("https://app.example.com")); // not allowedOriginPatterns("*")\n'
        "cors.setAllowCredentials(true);",
        "java",
    ),
    "dotnet": (
        "// ASP.NET Core\n"
        "builder.Services.AddCors(o => o.AddDefaultPolicy(p => p\n"
        '    .WithOrigins("https://app.example.com") // not SetIsOriginAllowed(_ => true)\n'
        "    .AllowCredentials()));",
        "csharp",
    ),
}

REDIRECT: dict[str, tuple[str, str]] = {
    "generic": (
        "from urllib.parse import urlsplit\n\n"
        "def safe_next(url: str) -> str:\n"
        "    parts = urlsplit(url.replace('\\\\', '/'))\n"
        "    # same-site relative paths only\n"
        "    if parts.scheme or parts.netloc or not url.startswith('/') or url.startswith('//'):\n"
        "        return '/'\n"
        "    return url",
        "python",
    ),
    "python": (
        "# Django ships the check\n"
        "from django.utils.http import url_has_allowed_host_and_scheme\n\n"
        'next_url = request.GET.get("next", "/")\n'
        "if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):\n"
        '    next_url = "/"\n'
        "return redirect(next_url)\n\n"
        "# Flask: accept same-site relative paths only\n"
        'if not next_url.startswith("/") or next_url.startswith(("//", "/\\\\")):\n'
        '    next_url = "/"',
        "python",
    ),
    "node": (
        "function safeNext(url) {\n"
        "  // same-site relative paths only\n"
        '  if (typeof url !== "string" || !url.startsWith("/") || /^\\/[\\/\\\\]/.test(url)) return "/";\n'
        "  return url;\n"
        "}\n"
        "res.redirect(safeNext(req.query.next));",
        "javascript",
    ),
    "java": (
        "// Spring: only same-site relative paths\n"
        'String next = request.getParameter("next");\n'
        'boolean local = next != null && next.startsWith("/")\n'
        '    && !next.startsWith("//") && !next.startsWith("/\\\\");\n'
        'return "redirect:" + (local ? next : "/");',
        "java",
    ),
    "dotnet": (
        "// ASP.NET Core\n"
        'return Url.IsLocalUrl(returnUrl) ? LocalRedirect(returnUrl) : RedirectToAction("Index");',
        "csharp",
    ),
    "php": (
        "$next = $_GET['next'] ?? '/';\n"
        "// same-site relative paths only\n"
        "if (!preg_match('#^/(?![/\\\\\\\\])#', $next)) { $next = '/'; }\n"
        "header('Location: ' . $next);",
        "php",
    ),
    "go": (
        "func safeNext(next string) string {\n"
        '\tif !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\\\") {\n'
        '\t\treturn "/"\n'
        "\t}\n"
        "\treturn next\n"
        "}",
        "go",
    ),
    "ruby": (
        "# Rails 7+: raises instead of leaving the site\n"
        'redirect_to params[:next].presence || "/", allow_other_host: false',
        "ruby",
    ),
}

XSS: dict[str, tuple[str, str]] = {
    "generic": (
        "// Don't: write untrusted input into markup\n"
        "el.innerHTML = value;\n\n"
        "// Do: assign it as text, or encode for the context it lands in\n"
        "el.textContent = value;",
        "javascript",
    ),
    "node": (
        "// React escapes text by default: render the value, don't inject it\n"
        "<p>{query}</p>\n\n"
        "// If HTML really must be rendered, sanitize it first\n"
        'import DOMPurify from "isomorphic-dompurify";\n'
        "<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />",
        "javascript",
    ),
    "python": (
        "{# Jinja2 / Django templates escape by default: keep it that way #}\n"
        "<p>You searched for {{ query }}</p>\n\n"
        "{# Never: {{ query|safe }}, mark_safe(query), autoescape off #}",
        "jinja",
    ),
    "java": (
        "<!-- Thymeleaf: th:text escapes, th:utext does not -->\n"
        '<p th:text="${query}"></p>\n\n'
        "// In hand-built output, use the OWASP Java Encoder\n"
        "out.write(Encode.forHtml(query));",
        "java",
    ),
    "dotnet": (
        "@* Razor encodes @expressions; Html.Raw does not *@\n<p>@Model.Query</p>",
        "cshtml",
    ),
    "php": (
        "<?php // encode at the point of output ?>\n"
        "<p><?= htmlspecialchars($query, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></p>",
        "php",
    ),
    "go": (
        "// html/template escapes by context; text/template does not\n"
        'tmpl := template.Must(template.New("page").Parse(`<p>{{.Query}}</p>`))',
        "go",
    ),
    "ruby": (
        "<%# ERB escapes <%= %>; raw and html_safe switch that off %>\n<p><%= params[:q] %></p>",
        "erb",
    ),
}

ERRORS: dict[str, tuple[str, str]] = {
    "generic": (
        "# nginx: never pass upstream error bodies through\n"
        "proxy_intercept_errors on;\n"
        "error_page 500 502 503 504 /50x.html;\n"
        "error_page 404 /404.html;",
        "nginx",
    ),
    "node": (
        "// Run with NODE_ENV=production, and register this last\n"
        "app.use((err, req, res, next) => {\n"
        "  const id = crypto.randomUUID();\n"
        "  console.error(id, err); // full detail stays in the log\n"
        '  res.status(500).json({ error: "Internal error", id });\n'
        "});",
        "javascript",
    ),
    "python": (
        "# Django settings.py (production)\n"
        "DEBUG = False\n\n"
        "# Flask: never app.run(debug=True) in production\n"
        "@app.errorhandler(Exception)\n"
        "def internal_error(e):\n"
        '    app.logger.exception("unhandled")\n'
        '    return {"error": "Internal error"}, 500',
        "python",
    ),
    "java": (
        "# Spring Boot application.properties\n"
        "server.error.include-stacktrace=never\n"
        "server.error.include-message=never\n"
        "server.error.whitelabel.enabled=false",
        "properties",
    ),
    "dotnet": (
        "// ASP.NET Core: the developer page only in Development\n"
        "if (!app.Environment.IsDevelopment())\n"
        '    app.UseExceptionHandler("/error");',
        "csharp",
    ),
    "php": (
        "; php.ini (production)\ndisplay_errors = Off\nlog_errors = On\nexpose_php = Off",
        "ini",
    ),
    "go": (
        "// Log the error; send the client a fixed message\n"
        'log.Printf("request %s: %v", id, err)\n'
        'http.Error(w, "Internal error", http.StatusInternalServerError)',
        "go",
    ),
    "ruby": (
        "# config/environments/production.rb (Rails)\nconfig.consider_all_requests_local = false",
        "ruby",
    ),
}


def banner_snippet(header: str, stack: str) -> tuple[str, str]:
    if header == "server":
        return (
            "# nginx\nserver_tokens off;\n\n# Apache\nServerTokens Prod\nServerSignature Off",
            "nginx",
        )
    if header == "x-aspnet-version":
        return (
            "<!-- web.config -->\n"
            "<system.web>\n"
            '  <httpRuntime enableVersionHeader="false" />\n'
            "</system.web>",
            "xml",
        )
    if header == "x-powered-by":
        if stack == "node":
            return ('app.disable("x-powered-by"); // Express', "javascript")
        if stack == "php":
            return ("; php.ini\nexpose_php = Off", "ini")
        if stack == "dotnet":
            return (
                "<!-- web.config -->\n"
                "<system.webServer>\n"
                "  <httpProtocol>\n"
                "    <customHeaders>\n"
                '      <remove name="X-Powered-By" />\n'
                "    </customHeaders>\n"
                "  </httpProtocol>\n"
                "</system.webServer>",
                "xml",
            )
    name = "-".join(p.capitalize() for p in header.split("-"))
    return (
        "# nginx, in front of the app\n"
        f"proxy_hide_header {name};\n\n"
        "# Apache (mod_headers)\n"
        f"Header always unset {name}\n\n"
        '# Express: app.disable("x-powered-by")   PHP: expose_php = Off',
        "nginx",
    )

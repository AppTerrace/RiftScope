import logging
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DataError
from starlette.middleware.sessions import SessionMiddleware

from app import APP_VERSION, deprecations, keys, password_policy, sessions
from app import api_tokens as token_auth
from app.admission import AdmissionMiddleware
from app.body_limit import BodyLimitMiddleware
from app.config import get_settings
from app.deps import CurrentUser
from app.logquiet import quiet_http_libraries
from app.offline import online, trust
from app.routers import (
    about,
    agent_access,
    ai,
    api_tokens,
    apk,
    ask,
    assets,
    audit,
    auth,
    authorizations,
    design,
    documents,
    finding_drafts,
    finding_import,
    finding_work,
    findings,
    flows,
    health,
    letters,
    methodology,
    notifications,
    offline,
    oidc,
    organizations,
    pentests,
    privacy,
    projects,
    report_identity,
    report_writing,
    reports,
    retests,
    saml,
    sample,
    scan_config_history,
    scan_presets,
    scan_resume,
    scans,
    schedules,
    sign_in,
    specs,
    standards,
    suppressions,
    system,
    targets,
    trackers,
    uploads,
    users,
)

log = logging.getLogger("riftscope")

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
CSRF_HEADER = "x-riftscope-csrf"
# The one route a foreign page posts to by design: a SAML identity provider's
# answer (app/routers/saml.py). It cannot carry the header; instead it must
# answer the request that this browser's own cookie names.
#
# And the agent endpoint (app/routers/agent_access.py), which has no ambient
# credential to ride on: it signs in with a bearer token only and refuses a
# request that carries the session cookie. Exempt, so that a client without
# a token is answered 401, as its protocol expects, not "Missing CSRF header".
CSRF_EXEMPT = frozenset({"/api/auth/saml/acs", "/api/mcp"})
# A year, and the names under this one: what deploy/nginx.conf sends too.
HSTS = "max-age=31536000; includeSubDomains"


def create_app() -> FastAPI:
    settings = get_settings()
    if problem := settings.secret_key_problem:
        raise RuntimeError(f"{problem}. Generate one with: openssl rand -hex 32")
    if problem := keys.problem(settings):
        raise RuntimeError(f"{problem}. Generate one with: openssl rand -hex 32")
    if problem := trust.problem(settings):
        raise RuntimeError(problem)
    if problem := online.problem(settings):
        raise RuntimeError(problem)
    if problem := settings.capacity_problem:
        raise RuntimeError(problem)
    if problem := settings.second_factor_roles_problem:
        raise RuntimeError(problem)
    if problem := password_policy.lists_problem():
        raise RuntimeError(problem)
    if warning := settings.database_password_warning:
        log.warning("%s", warning)
    # Retests and test logins are sent from here, and scans too where there
    # is no separate worker.
    from app import system_check

    for warning in system_check.egress_warnings():
        log.warning("%s", warning)

    # The description of the API, and the page that shows it, are served
    # below to a signed-in person only: FastAPI's own routes for them take no
    # sign-in, so they are off.
    app = FastAPI(
        title="RiftScope API",
        version=APP_VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.get("/api/openapi.json", include_in_schema=False)
    def api_description(_user: CurrentUser) -> JSONResponse:
        return JSONResponse(app.openapi())

    @app.get("/api/docs", include_in_schema=False)
    def api_description_page(_user: CurrentUser) -> Response:
        return get_swagger_ui_html(openapi_url="/api/openapi.json", title="RiftScope API")

    from app.offline.service import LicenseBlock

    @app.exception_handler(LicenseBlock)
    async def _license_block(request: Request, exc: LicenseBlock) -> Response:
        return JSONResponse({"detail": exc.detail()}, status_code=403)

    @app.exception_handler(DataError)
    async def _unstorable_value(request: Request, exc: DataError) -> Response:
        # A value the request's schema let through and the database cannot hold
        # (a NUL character in a string, a number out of the column's range). It
        # is the caller's input that is wrong, not the server.
        log.warning("%s %s: unstorable value (%s)", request.method, request.url.path, exc.orig)
        return JSONResponse(
            {"detail": "The request holds a value that cannot be stored (a NUL character?)"},
            status_code=422,
        )

    @app.middleware("http")
    async def csrf_and_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        # Cookie sessions + SameSite=Lax, plus a custom header that cross-site forms cannot set.
        # The header guards the ambient cookie. A request that authenticates with an
        # API token in the Authorization header and carries no session cookie has
        # no ambient credential a foreign page could ride on, so it is exempt.
        has_token = token_auth.bearer_token(request) is not None
        token_only = has_token and not sessions.has_session_cookie(request)
        if (
            request.method not in SAFE_METHODS
            and request.headers.get(CSRF_HEADER) != "1"
            and not token_only
            and request.url.path not in CSRF_EXEMPT
        ):
            return JSONResponse({"detail": "Missing CSRF header"}, status_code=403)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Cache-Control", "no-store")
        # A route the register lists as deprecated says so to its caller
        # (docs/deprecation-policy.md); it answers as it did before.
        route = request.scope.get("route")
        for name, value in deprecations.headers_for(
            request.method, getattr(route, "path", None)
        ).items():
            response.headers.setdefault(name, value)
        if settings.secure_cookies:
            # The public address is https: say so to the browser, for an API
            # reached without the shipped web server in front (which sends
            # its own and hides this one: deploy/nginx.conf).
            response.headers.setdefault("Strict-Transport-Security", HSTS)
        return response

    # Holds OIDC state/nonce/PKCE verifier during the redirect round-trip only.
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.secret_key,
        session_cookie=settings.cookie_name("rs_oidc"),
        max_age=600,
        same_site="lax",
        https_only=settings.secure_cookies,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        # Paged lists carry their total here; a cross-origin UI must be able to read it.
        expose_headers=[
            "X-Total-Count",
            "X-Audit-Last-Id",
            "X-Audit-Through",
            "X-Audit-More",
            "X-Audit-Withheld",
        ],
    )
    # Requests take their turn (app/admission.py) before any of the above runs.
    app.add_middleware(
        AdmissionMiddleware,
        limit=settings.max_concurrent_requests,
        queue_seconds=settings.request_queue_seconds,
    )
    # Outermost: what a request may carry is settled before anything reads it.
    app.add_middleware(BodyLimitMiddleware)

    @app.on_event("startup")
    def _startup_logging() -> None:
        """The scan lifecycle is logged at INFO (a scan started, how it ended,
        an executor lost). Under a server that configures only its own loggers
        those lines went nowhere; give ours a handler unless the deployment
        has set logging up itself."""
        # Whatever the deployment's own logging is set to, the HTTP libraries
        # do not log request lines here (app/logquiet.py).
        quiet_http_libraries()
        ours = logging.getLogger("riftscope")
        if not ours.handlers and not logging.getLogger().handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(
                logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
            )
            ours.addHandler(handler)
            ours.setLevel(logging.INFO)
            ours.propagate = False

    @app.on_event("startup")
    def _startup_sync() -> None:
        from app.db import get_sessionmaker
        from app.resolutions_seed import seed_resolutions
        from app.scanning import dispatch, killswitch, runner

        embedded = not dispatch.is_external()
        if embedded:
            # Working directories of engine runs a killed process never removed
            # (a ZAP plan holds an authenticated scan's session).
            from app import workdirs

            workdirs.sweep_stale()
        try:
            with get_sessionmaker()() as db:
                killswitch.sync_from_db(db)
                # The standards a signed package delivered (the taxonomy
                # package) are read from the release in use.
                from app.offline import standards_package

                standards_package.sync(db)
                # Only the process that executes scans may close out interrupted
                # ones, and only its own. With an external worker the scans are
                # not this process's to touch (the worker does it at its start).
                interrupted = (
                    runner.recover_interrupted(db, owner=dispatch.EMBEDDED_OWNER) if embedded else 0
                )
                if interrupted:
                    logging.getLogger("riftscope").warning(
                        "marked %d scan(s) interrupted by the last shutdown as failed", interrupted
                    )
                if embedded:
                    # The same for the deep analysis of APKs this process ran.
                    from app.apk import pipeline

                    pipeline.recover(db, dispatch.EMBEDDED_OWNER)
                    pipeline.sweep_files(db)
                    # …and for the design documents it was reading.
                    from app.design import reader as design_reader

                    design_reader.recover(db, dispatch.EMBEDDED_OWNER)
                seed_resolutions(db)
                db.commit()
                # One installation serves one testing firm
                # (docs/adr/0018-access-control.md): said at start-up where
                # nothing names the firm, and in the system check always.
                from app import system_check

                firm = system_check.one_firm(db)
                if firm.state == system_check.WARNING:
                    logging.getLogger("riftscope").warning("%s %s", firm.says, firm.fix)
        except Exception as e:  # DB may not be ready in some contexts
            logging.getLogger("riftscope").warning("startup sync skipped: %s", e)
        if embedded:
            # The API executes scans itself: serve the queue and the schedules
            # from a background loop (approvals also dispatch at once).
            loop = dispatch.ExecutorLoop(get_sessionmaker(), dispatch.EMBEDDED_OWNER)
            loop.start()
            app.state.scan_executor = loop

    @app.on_event("shutdown")
    def _shutdown() -> None:
        from app import notify, sweeps

        loop = getattr(app.state, "scan_executor", None)
        if loop is not None:
            # A drain, not a drop: the scans this process runs end at their
            # next request, keep what they found and close their rows.
            loop.shutdown()
        # The housekeeping threads end with the service: nothing goes on
        # reading and writing the database after it has stopped serving.
        sweeps.stop()
        notify.stop_worker()

    @app.on_event("startup")
    def _startup_background() -> None:
        """Platform housekeeping: the configuration-history baseline, the
        notification sender and the hourly sweep. Like the hook above, this runs
        only when the server starts — never under the test client."""
        from app import notify, sweeps
        from app import scan_config_history as config_history
        from app.db import get_sessionmaker

        try:
            with get_sessionmaker()() as db:
                config_history.ensure_baseline(db)
                db.commit()
        except Exception as e:
            logging.getLogger("riftscope").warning("configuration baseline skipped: %s", e)
        if settings.background_jobs:
            notify.start_worker(get_sessionmaker())
            sweeps.start(get_sessionmaker())

    for r in (
        health.router,
        auth.router,
        oidc.router,
        saml.router,
        sign_in.router,
        users.router,
        organizations.router,
        projects.router,
        targets.router,
        assets.router,
        letters.router,
        scans.router,
        scan_resume.router,
        schedules.router,
        scan_presets.router,
        specs.router,
        design.router,
        apk.router,
        uploads.router,
        findings.router,
        finding_work.router,
        finding_import.router,
        retests.router,
        methodology.router,
        pentests.router,
        flows.router,
        reports.router,
        report_writing.router,
        standards.router,
        report_identity.router,
        offline.router,
        system.router,
        about.router,
        scan_config_history.router,
        notifications.router,
        api_tokens.router,
        suppressions.router,
        trackers.router,
        documents.router,
        authorizations.router,
        audit.router,
        ai.router,
        finding_drafts.router,
        agent_access.router,
        ask.router,
        sample.router,
        privacy.router,
    ):
        app.include_router(r, prefix="/api")
    return app


app = create_app()

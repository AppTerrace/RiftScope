from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.sessions import SessionMiddleware

from app.config import get_settings
from app.routers import (
    ai,
    audit,
    auth,
    documents,
    findings,
    health,
    offline,
    oidc,
    organizations,
    projects,
    reports,
    scan_presets,
    scans,
    schedules,
    specs,
    system,
    targets,
    users,
)

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
CSRF_HEADER = "x-riftscope-csrf"


def create_app() -> FastAPI:
    settings = get_settings()
    if settings.is_production and settings.secret_key.startswith("dev-"):
        raise RuntimeError("RS_SECRET_KEY must be set in production")
    if settings.is_production and settings.is_dev_vendor_key:
        raise RuntimeError("RS_VENDOR_PUBLIC_KEY must be set to the real key in production")

    app = FastAPI(
        title="RiftScope API",
        version="0.1.0",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )

    from app.offline.service import LicenseBlock

    @app.exception_handler(LicenseBlock)
    async def _license_block(request: Request, exc: LicenseBlock) -> Response:
        return JSONResponse({"detail": {"message": exc.message, "code": exc.code}}, status_code=403)

    @app.middleware("http")
    async def csrf_and_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        # Cookie sessions + SameSite=Lax, plus a custom header that cross-site forms cannot set.
        if request.method not in SAFE_METHODS and request.headers.get(CSRF_HEADER) != "1":
            return JSONResponse({"detail": "Missing CSRF header"}, status_code=403)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    # Holds OIDC state/nonce/PKCE verifier during the redirect round-trip only.
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.secret_key,
        session_cookie="rs_oidc",
        max_age=600,
        same_site="lax",
        https_only=settings.cookie_secure,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        # Paged lists carry their total here; a cross-origin UI must be able to read it.
        expose_headers=["X-Total-Count"],
    )

    @app.on_event("startup")
    def _startup_sync() -> None:
        import logging

        from app.db import get_sessionmaker
        from app.resolutions_seed import seed_resolutions
        from app.scanning import dispatch, killswitch, runner

        embedded = not dispatch.is_external()
        try:
            with get_sessionmaker()() as db:
                killswitch.sync_from_db(db)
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
                seed_resolutions(db)
                db.commit()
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
        loop = getattr(app.state, "scan_executor", None)
        if loop is not None:
            loop.stop(wait=5)

    for r in (
        health.router,
        auth.router,
        oidc.router,
        users.router,
        organizations.router,
        projects.router,
        targets.router,
        scans.router,
        schedules.router,
        scan_presets.router,
        specs.router,
        findings.router,
        reports.router,
        offline.router,
        system.router,
        documents.router,
        audit.router,
        ai.router,
    ):
        app.include_router(r, prefix="/api")
    return app


app = create_app()

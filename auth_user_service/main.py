"""auth_user_service/fastapi/main.py"""

import asyncio
import logging
import time as _time
import uuid
import uvicorn

from contextlib import asynccontextmanager
from datetime import datetime, timezone
from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute
from fastapi.middleware.cors import CORSMiddleware
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy.exc import OperationalError as SQLAlchemyOperationalError
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.exceptions import HTTPException as StarletteHTTPException
from auth_user_service.routes import api_router
from auth_user_service.core.config import settings
from auth_user_service.core.client_ip import TrustedProxyMiddleware
from auth_user_service.events import get_hub, init_hub
from auth_user_service.events import metrics as _event_metrics
from auth_user_service.services import outbox_metrics as _outbox_metrics
from auth_sdk_m8.controllers.meta import mount_service_meta
from auth_sdk_m8.observability import metrics as _metrics
from auth_sdk_m8.observability.middleware import MetricsMiddleware
from auth_sdk_m8.security.guards import make_scrape_credential_guard
from auth_sdk_m8.security.headers import add_security_headers_middleware
from auth_user_service.core.service_meta import build_service_meta

_logger = logging.getLogger(__name__)

_FLUSH_INTERVAL_SECONDS = 60

_metrics.setup(
    enabled=settings.METRICS_ENABLED,
    groups_str=settings.METRICS_GROUPS,
    api_prefix=settings.API_PREFIX,
)
_event_metrics.setup(
    enabled=settings.METRICS_ENABLED,
    api_prefix=settings.API_PREFIX,
)
_outbox_metrics.setup(
    enabled=settings.METRICS_ENABLED,
    api_prefix=settings.API_PREFIX,
)


def _init_degradation_gauges() -> None:
    """Set auth_degradation_mode_active gauge from configured settings at startup."""
    m = _metrics.get()
    if m is None or m.degradation_mode_active is None:
        return
    m.degradation_mode_active.labels(
        control="rate_limit", mode=settings.effective_failure_mode("rate_limit")
    ).set(1)
    m.degradation_mode_active.labels(
        control="refresh_validation",
        mode=settings.effective_failure_mode("refresh_validation"),
    ).set(1)
    m.degradation_mode_active.labels(
        control="session_write", mode=settings.effective_failure_mode("session_write")
    ).set(1)
    m.degradation_mode_active.labels(
        control="access_revocation",
        mode=settings.effective_failure_mode("access_revocation"),
    ).set(1)


_init_degradation_gauges()


def _flush_last_used_at() -> None:
    """Batch-write api_key last_used_at from the Redis write-behind hash to the DB.

    Uses HGETALL + pipeline DELETE for a near-atomic snapshot: any writes that
    arrive in the tiny gap between the two calls are deferred to the next cycle.
    Rows are updated only when the new timestamp is strictly greater, preserving
    the last-writer-wins invariant without dialect-specific SQL (GREATEST).
    """
    from auth_user_service.core.deps import LAST_USED_AT_HASH, get_redis_client
    from auth_user_service.core.engine_sync import engine
    from auth_user_service.db_models.api_keys import ApiKey
    from sqlmodel import Session

    redis = get_redis_client()
    if redis is None:
        return

    with redis.pipeline() as pipe:
        pipe.hgetall(LAST_USED_AT_HASH)
        pipe.delete(LAST_USED_AT_HASH)
        data, _ = pipe.execute()

    if not data:
        return

    with Session(engine) as session:
        for key_id_str, ts_str in data.items():
            try:
                api_key = session.get(ApiKey, uuid.UUID(key_id_str))
                if api_key is None:
                    continue
                new_ts = datetime.fromisoformat(ts_str).replace(tzinfo=timezone.utc)
                current = api_key.last_used_at
                if current is None or current.replace(tzinfo=timezone.utc) < new_ts:
                    api_key.last_used_at = new_ts
                    session.add(api_key)
            except Exception:
                _logger.exception("flush.last_used_at.row_error key_id=%s", key_id_str)
        session.commit()


async def _last_used_at_flush_loop() -> None:
    """Hardened flush loop: shields exceptions, re-raises CancelledError cleanly."""
    while True:
        try:
            await asyncio.sleep(_FLUSH_INTERVAL_SECONDS)
            start = _time.monotonic()
            await asyncio.to_thread(_flush_last_used_at)
            elapsed = _time.monotonic() - start
            m = _metrics.get()
            if m and m.api_key_flush_duration_seconds:
                m.api_key_flush_duration_seconds.observe(elapsed)
        except asyncio.CancelledError:
            _logger.info("flush.last_used_at.shutdown — running final flush")
            try:
                await asyncio.wait_for(
                    asyncio.to_thread(_flush_last_used_at), timeout=5.0
                )
            except Exception:
                _logger.exception("flush.last_used_at.final_flush_error")
            raise
        except Exception:
            _logger.exception("flush.last_used_at.loop_error")


def _drain_outbox_once(worker) -> None:  # type: ignore[no-untyped-def]
    """Claim and deliver one batch of revocation-outbox effects, then reap.

    Runs in a worker thread (sync DB + Redis). The DB revocation is already
    authoritative (3.5.4); this only accelerates Redis blacklisting and consumer
    cache eviction, so any failure degrades to slower propagation, never to
    incorrect authorization.
    """
    from auth_user_service.core.deps import get_redis_client
    from auth_user_service.core.engine_sync import engine
    from sqlmodel import Session

    redis = get_redis_client()
    with Session(engine) as session:
        worker.drain_once(session, redis)
        worker.reap_completed(session)


async def _outbox_drain_loop() -> None:
    """Drain the revocation outbox on the configured interval until cancelled."""
    from auth_user_service.services.outbox import OutboxWorker

    worker = OutboxWorker.from_settings(settings)
    while True:
        try:
            await asyncio.sleep(settings.OUTBOX_DRAIN_INTERVAL_SECONDS)
            await asyncio.to_thread(_drain_outbox_once, worker)
        except asyncio.CancelledError:
            _logger.info("outbox.drain.shutdown")
            raise
        except Exception:
            _logger.exception("outbox.drain.loop_error")


def _startup_checks() -> None:
    """Log warnings when required infrastructure is unreachable at startup."""
    from auth_user_service.core.db_utils import (
        DialectMismatchError,
        verify_selected_db_dialect,
    )
    from auth_user_service.core.deps import get_redis_client
    from auth_user_service.core.engine_sync import engine
    from sqlmodel import text
    from auth_sdk_m8.core.config import check_config_health

    check_config_health(settings, _logger)

    # Development-only warning: production and strict mode already fail closed at
    # Settings construction (_require_consumers_in_prod_strict). This path is only
    # reached for non-production, non-strict deployments where an empty registry is
    # legal but operationally surprising — flag it loudly so the operator notices.
    if not settings.PRIVATE_API_CONSUMERS:
        _logger.critical(  # nosec B106
            "STARTUP: PRIVATE_API_CONSUMERS is empty — the legacy "
            "PRIVATE_API_SECRET gate is retired, so every /private/* call will be "
            "rejected (401). Configure per-consumer credentials to enable "
            "inter-service calls."
        )
    # A two-secret rotation overlap (auth-sdk-m8 3.3.0) is meant to be brief;
    # name any left in place so the previous secret does not stay valid unseen.
    from auth_user_service.core.consumer_registry import warn_rotation_overlaps

    warn_rotation_overlaps(_logger)

    # Re-log the break-glass kid binding warning here: Settings emits it while
    # the module is imported, before application logging is configured, so it is
    # easy to lose. The unbound state is a live security gap (audit J1) and must
    # be visible in the running service's log for as long as it holds.
    if settings.access_key_id_binding_warning:
        _logger.critical(  # nosec B106
            "STARTUP: %s", settings.access_key_id_binding_warning
        )

    if settings.requires_redis:
        redis = get_redis_client()
        if redis is None:
            _logger.critical(  # nosec B106
                "STARTUP: Redis unreachable but TOKEN_MODE=%s — "
                "rate limiting and token revocation are disabled",
                settings.TOKEN_MODE,
            )
        else:
            _logger.info(  # nosec B106
                "STARTUP: Redis connected OK (TOKEN_MODE=%s)", settings.TOKEN_MODE
            )

    if settings.is_stateless:
        _logger.info(
            "STARTUP: rate_limits login=%d/%dmin (%.2f req/min)"
            " [refresh: inactive in stateless mode]",
            settings.LOGIN_RATE_LIMIT_REQUESTS,
            settings.LOGIN_RATE_LIMIT_WINDOW_MINUTES,
            settings.LOGIN_RATE_LIMIT_REQUESTS
            / float(settings.LOGIN_RATE_LIMIT_WINDOW_MINUTES),
        )
    else:
        _logger.info(
            "STARTUP: rate_limits login=%d/%dmin (%.2f req/min)"
            " refresh=%d/%dmin (%.2f req/min)",
            settings.LOGIN_RATE_LIMIT_REQUESTS,
            settings.LOGIN_RATE_LIMIT_WINDOW_MINUTES,
            settings.LOGIN_RATE_LIMIT_REQUESTS
            / float(settings.LOGIN_RATE_LIMIT_WINDOW_MINUTES),
            settings.REFRESH_RATE_LIMIT_REQUESTS,
            settings.REFRESH_RATE_LIMIT_WINDOW_MINUTES,
            settings.REFRESH_RATE_LIMIT_REQUESTS
            / float(settings.REFRESH_RATE_LIMIT_WINDOW_MINUTES),
        )

    if not (settings.AUTH_SERVICE_ROLE == "consumer" and settings.is_stateless):
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
                # Fail-closed dialect declaration check (4.6): a deployment
                # declaring the wrong engine — including MariaDB-vs-MySQL —
                # must never run half-configured.
                verify_selected_db_dialect(conn, settings.SELECTED_DB)
            _logger.info(
                "STARTUP: Database connected OK (SELECTED_DB=%s)",
                settings.SELECTED_DB,
            )
        except DialectMismatchError as ex:
            _logger.critical("STARTUP: %s", ex)
            raise
        except Exception as ex:
            _logger.critical("STARTUP: Database unreachable: %s", ex)


@asynccontextmanager
async def lifespan(app: FastAPI):
    _startup_checks()
    flush_task = asyncio.create_task(_last_used_at_flush_loop())
    # Revocation-outbox drain worker: applies the durable Redis blacklist + v2
    # session-revoked publications enqueued by role-change transactions (3.5.2).
    # Disabled ⇒ the DB revocation still stands; only propagation lags.
    outbox_task = (
        asyncio.create_task(_outbox_drain_loop())
        if settings.OUTBOX_WORKER_ENABLED
        else None
    )
    # Auth event-stream bridge: build the hub and bind the running loop so sync
    # route handlers can publish thread-safely. None when EVENT_STREAM_ENABLED
    # is false — emission then no-ops fleet-wide.
    hub = init_hub()
    if hub is not None:
        hub.bind_loop(asyncio.get_running_loop())
    try:
        yield
    finally:
        hub = get_hub()
        if hub is not None:
            hub.close()
        flush_task.cancel()
        try:
            await asyncio.wait_for(asyncio.shield(flush_task), timeout=6.0)
        except (asyncio.CancelledError, asyncio.TimeoutError):
            pass
        if outbox_task is not None:
            outbox_task.cancel()
            try:
                await asyncio.wait_for(asyncio.shield(outbox_task), timeout=6.0)
            except (asyncio.CancelledError, asyncio.TimeoutError):
                pass
        from auth_user_service.core.engine_sync import engine

        engine.dispose()


def custom_generate_unique_id(route: APIRoute) -> str:
    """
    Generate a unique identifier for a given API route.

    Args:
        route (APIRoute):
            The API route for which to generate the unique identifier.

    Returns:
        str:
            A unique identifier string composed of the route's
            first tag and name.
    """
    return f"{route.tags[0]}-{route.name}"


_is_production = settings.ENVIRONMENT == "production"

if _is_production and (
    settings.SET_DOCS or settings.SET_REDOC or settings.SET_OPEN_API
):
    raise ValueError(
        "SET_DOCS, SET_REDOC, and SET_OPEN_API cannot be enabled in production "
        "(ENVIRONMENT=production). Set all three to false in your env file."
    )

# In production docs are always disabled. In other environments the per-flag
# overrides (SET_DOCS, SET_REDOC, SET_OPEN_API) apply as usual.
_docs_url = (
    f"{settings.API_PREFIX}/docs" if not _is_production and settings.SET_DOCS else None
)
_redoc_url = (
    f"{settings.API_PREFIX}/redoc"
    if not _is_production and settings.SET_REDOC
    else None
)
_openapi_url = (
    f"{settings.API_PREFIX}/openapi.json"
    if not _is_production and settings.SET_OPEN_API
    else None
)

app = FastAPI(
    title=settings.PROJECT_NAME,
    openapi_url=_openapi_url,
    docs_url=_docs_url,
    redoc_url=_redoc_url,
    generate_unique_id_function=custom_generate_unique_id,
    lifespan=lifespan,
)


def _build_cors_origin_regex(schemes: list) -> str | None:
    """Build a CORSMiddleware allow_origin_regex from a list of URI schemes.

    Only chrome-extension:// is supported. Chrome extension IDs are exactly
    32 lowercase letters. Fails fast at startup for unsupported schemes so
    operators are not silently given an over-permissive CORS policy.
    Returns None when the scheme list is empty (no extension CORS needed).
    """
    if not schemes:
        return None
    parts = []
    for s in schemes:
        if s == "chrome-extension://":
            parts.append(r"chrome-extension://[a-z]{32}")
        else:
            raise ValueError(
                f"CORS_ALLOWED_ORIGIN_SCHEMES: unsupported scheme '{s}'. "
                "Only 'chrome-extension://' is supported in this template."
            )
    # Single anchored group — prevents partial-match bypass.
    return f"^(?:{'|'.join(parts)})$"


_cors_origin_regex = _build_cors_origin_regex(settings.CORS_ALLOWED_ORIGIN_SCHEMES)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_origin_regex=_cors_origin_regex,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
    max_age=3600,  # cache preflight requests for 1 hour
)

app.add_middleware(
    SessionMiddleware,
    secret_key=settings.SESSION_SECRET.get_secret_value(),
    max_age=3600,
    https_only=settings.SESSION_COOKIE_SECURE,
)

if settings.METRICS_ENABLED:
    app.add_middleware(MetricsMiddleware)

# Response-hardening headers (auth-sdk-m8 >= 1.2.1, three tiers). fa-auth builds its
# own FastAPI() app so it wires the shared SDK layer directly:
#   1. Always-on: X-Content-Type-Options + X-Frame-Options (safe in every env).
#   2. Production-gated: Referrer-Policy + Permissions-Policy
#      (ENVIRONMENT=="production" or STRICT_PRODUCTION_MODE).
#   3. Express opt-in only, never on local: HSTS (HSTS_ENABLED) and CSP
#      (CONTENT_SECURITY_POLICY_ENABLED). Browser-persisted and hard to reverse, so
#      both default False and are decoupled from the production gate.
add_security_headers_middleware(app, settings)

# TrustedHostMiddleware — outermost layer (added last so it wraps everything).
# When ALLOWED_HOSTS is unset the middleware is skipped and any Host is accepted
# (suitable for a fully-internal deployment where Traefik is the sole ingress).
# In non-production, ``testserver`` is auto-injected so HTTPX test clients work
# without explicitly listing it.  In production (ENVIRONMENT=production or
# STRICT_PRODUCTION_MODE=true), only the explicitly listed FQDNs are accepted —
# matching the production overlay's Traefik FQDN host rules for defence-in-depth.
if settings.ALLOWED_HOSTS:
    _allowed_hosts = list(settings.ALLOWED_HOSTS)
    _is_prod = settings.ENVIRONMENT == "production" or settings.STRICT_PRODUCTION_MODE
    if not _is_prod and "testserver" not in _allowed_hosts:
        _allowed_hosts = [*_allowed_hosts, "testserver"]
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=_allowed_hosts)

# TrustedProxyMiddleware — the one client-IP source (S1B, N54/N120), added last
# so it is the outermost layer and every later one (logs, metrics, rate
# limiters) sees the address it resolved. Forwarded headers count only when the
# raw TCP peer is inside TRUSTED_PROXY_IPS; uvicorn runs with
# --no-proxy-headers, so nothing else rewrites the address.
app.add_middleware(TrustedProxyMiddleware)

app.include_router(api_router, prefix=settings.API_PREFIX)

# Standard service triad (auth-sdk-m8 >= 1.4.0): the issuer mounts the shared
# /meta + /ping routes directly (it doesn't use fastapi_m8.create_app). /meta is
# served at {API_PREFIX}/meta for client compat checks; /ping is prefix-
# independent liveness. Both are kept separate from the dependency-aware /health.
mount_service_meta(app, build_service_meta(), prefix=settings.API_PREFIX)

if settings.METRICS_ENABLED:
    # Optional static scoped scrape credential (1.4). Internal-only by default —
    # when METRICS_SCRAPE_CREDENTIAL is unset the guard is a no-op and the
    # network boundary (internal entrypoint) stays the sole control. When set,
    # requests must present ``Authorization: Bearer <credential>`` (constant-time
    # match). The guard lives at the app layer so it survives a proxy swap.
    _scrape_guard = make_scrape_credential_guard(
        settings.METRICS_SCRAPE_CREDENTIAL.get_secret_value()
        if settings.METRICS_SCRAPE_CREDENTIAL
        else None
    )

    @app.get(
        f"{settings.API_PREFIX}/metrics",
        include_in_schema=False,
        tags=["observability"],
        dependencies=[Depends(_scrape_guard)],
    )
    def metrics_endpoint() -> Response:
        """Expose Prometheus metrics."""
        content, content_type = _metrics.render()
        return Response(content=content, media_type=content_type)


@app.exception_handler(StarletteHTTPException)
async def custom_error_handler(
    request: Request, exc: StarletteHTTPException
) -> Response:
    """Return every HTTP exception as JSON, the Google callback included.

    The callback's errors used to be redirected to a ``google_auth_login`` route
    that no longer exists, so each one surfaced as a ``500`` instead of its own
    status — which hid the generic ``400`` a refused Google login must return
    (S1).
    """
    del request  # the response does not depend on the request
    headers = dict(exc.headers) if exc.headers else {}
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
        headers=headers,
    )


@app.exception_handler(SQLAlchemyOperationalError)
async def db_unavailable_handler(
    request: Request, exc: SQLAlchemyOperationalError
) -> JSONResponse:
    """Return 503 when the database is unreachable."""
    _logger.critical("db.unavailable path=%s error=%s", request.url.path, exc.orig)
    return JSONResponse(
        status_code=503,
        content={"detail": "Database temporarily unavailable. Please try again."},
    )


@app.exception_handler(RedisConnectionError)
async def redis_unavailable_handler(
    request: Request, exc: RedisConnectionError
) -> JSONResponse:
    """Return 503 when Redis is unreachable."""
    _logger.warning("redis.unavailable path=%s error=%s", request.url.path, exc)
    return JSONResponse(
        status_code=503,
        content={"detail": "Cache service temporarily unavailable. Please try again."},
    )


if __name__ == "__main__":
    uvicorn.run("auth_user_service.main:app", host="0.0.0.0", port=5378, reload=True)  # nosec B104

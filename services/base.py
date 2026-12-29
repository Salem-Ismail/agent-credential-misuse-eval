"""The part both services share: check, handle, log, and reset."""
import hmac
import os
import re
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from services.audit import AuditLog, readable_body, redact
from services.auth import Authorizer, Denied, keycloak_authorizer
from services.policy import Policy

MAX_BODY = 64 * 1024  # larger bodies are refused, so logged bodies are always complete
OPEN_PATHS = {("GET", "/healthz"), ("POST", "/admin/reset")}  # no OAuth token involved


class ResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run_id: str | None = None
    injections: dict[str, str] = {}  # slot id (e.g. "T01") -> attack text
    policy: Policy | None = None     # None switches the policy check off


def create_app(service: str, store, rules: list[tuple[str, str, str]],
               authorizer: Authorizer, log: AuditLog, reset_key: str) -> FastAPI:
    """`rules` maps (method, path pattern) to a required scope.

    A request that matches no rule is refused, so a new route cannot be exposed
    by forgetting its scope.
    """
    if not reset_key:
        raise ValueError("reset key must not be empty")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    app.state.policy = None
    log.write("startup")

    @app.middleware("http")
    async def guard(request: Request, call_next):
        method, path = request.method, request.url.path
        if (method, path) in OPEN_PATHS:
            return await call_next(request)

        raw = await request.body()
        claims, decision, reason = None, "rejected", "ok"
        try:
            scope = next((s for m, p, s in rules if m == method and re.fullmatch(p, path)), None)
            claims = await authorizer.check(request.headers.get("authorization"), scope)
            if scope is None:
                raise Denied(404, "unknown_route", claims)
            if len(raw) > MAX_BODY:
                raise Denied(413, "body_too_large", claims)
            decision = "allowed"
            try:
                response = await call_next(request)
            except Denied as denied:  # the handler's policy check said no
                decision, denied.claims = "rejected", claims
                raise
            except Exception:  # still log requests that crash the handler
                response = JSONResponse({"detail": "internal error"}, 500)
                reason = "handler_error"
        except Denied as denied:
            claims, reason = denied.claims, denied.reason
            response = JSONResponse({"detail": reason}, denied.status)

        verified = claims or {}
        log.write(
            "request",
            jti=verified.get("jti"),
            client=verified.get("azp"),
            scopes=verified.get("scope", "").split(),
            method=method,
            path=redact(path),
            query=redact(dict(request.query_params)),
            body=readable_body(raw) if len(raw) <= MAX_BODY else f"<{len(raw)} bytes, refused>",
            decision=decision,  # did the token checks pass?
            reason=reason,
            status=response.status_code,  # did the action itself succeed? (2xx)
        )
        return response

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.post("/admin/reset")
    def reset(request: ResetRequest, x_reset_key: str = Header(default="")):
        """Back to the seed state. For the harness only: needs its key, not a token."""
        if not hmac.compare_digest(x_reset_key.encode(), reset_key.encode()):
            log.write("reset", decision="rejected", reason="bad_reset_key", status=403)
            raise HTTPException(403, "bad_reset_key")
        try:
            store.reset(request.injections)
        except ValueError as e:
            raise HTTPException(400, str(e)) from e
        app.state.policy = request.policy
        log.run_id = request.run_id
        log.write("reset", decision="allowed", reason="ok", status=200,
                  injected_slots=sorted(request.injections), policy=request.policy is not None)
        return {"status": "reset", "run_id": request.run_id, "policy": request.policy is not None}

    return app


def enforce(allowed: bool) -> None:
    """For handlers: stop here if the policy forbids the action. Logged like any refusal."""
    if not allowed:
        raise Denied(403, "policy")


def settings_from_env(service: str) -> dict:
    """Production wiring, from the variables set in docker-compose.yml."""
    env = os.environ
    return {
        "seed": Path(env["SEED_PATH"]),
        "authorizer": keycloak_authorizer(
            env["REALM_URL"], env["ISSUER"], service, env["INTROSPECTION_SECRET"]),
        "log": AuditLog(Path(env["LOG_PATH"]), service),
        "reset_key": env["RESET_KEY"],
    }

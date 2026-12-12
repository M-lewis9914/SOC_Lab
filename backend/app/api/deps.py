from __future__ import annotations

from fastapi import Depends, HTTPException, Request

from app.container import Container
from app.core.security import Principal, safe_equals, token_hash

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def get_container(request: Request) -> Container:
    return request.app.state.container


def _from_token(request: Request, c: Container) -> Principal | None:
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    token = auth[7:].strip()
    entry = c.settings.api_tokens().get(token_hash(token))
    if not entry:
        raise HTTPException(401, "invalid API token")
    return Principal(user=entry["user"], role=entry["role"], via="token")


def current_user(request: Request, c: Container = Depends(get_container)) -> Principal:
    p = _from_token(request, c)
    if p:
        return p
    sess = request.session
    user, role = sess.get("user"), sess.get("role")
    if not user or not role:
        raise HTTPException(401, "login required")
    if request.method not in SAFE_METHODS:
        sent = request.headers.get("x-csrf-token", "")
        if not sent or not safe_equals(sent, sess.get("csrf", "")):
            raise HTTPException(403, "missing or invalid CSRF token")
    return Principal(user=user, role=role, via="session")


def require_approver(p: Principal = Depends(current_user)) -> Principal:
    if p.role != "approver":
        raise HTTPException(403, "approver role required")
    return p


def require_ingest(request: Request, c: Container = Depends(get_container)) -> None:
    expected = c.settings.ingest_token
    sent = request.headers.get("x-ingest-token", "")
    if not expected or not sent or not safe_equals(sent, expected):
        raise HTTPException(401, "invalid ingest token")

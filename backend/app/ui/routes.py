from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.api.deps import get_container
from app.api.views import incident_detail, incident_summary
from app.container import Container

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
router = APIRouter()


def _user(request: Request):
    s = request.session
    return {"user": s.get("user"), "role": s.get("role"), "csrf": s.get("csrf")} if s.get("user") else None


def _render(request: Request, name: str, ctx: dict, c: Container):
    base = {"request": request, "me": _user(request), "settings": c.settings, "executors": c.executor_modes,
            "paused": c.stack.response.paused()}
    return templates.TemplateResponse(request, name, {**base, **ctx})


@router.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/ui/incidents")


@router.get("/ui", include_in_schema=False)
def ui_root():
    return RedirectResponse("/ui/incidents")


@router.get("/ui/login", response_class=HTMLResponse, include_in_schema=False)
def login_page(request: Request, c: Container = Depends(get_container)):
    return _render(request, "login.html", {}, c)


@router.get("/ui/incidents", response_class=HTMLResponse, include_in_schema=False)
def queue(request: Request, fragment: str = "", c: Container = Depends(get_container)):
    if not _user(request):
        return RedirectResponse("/ui/login")
    rows = [incident_summary(c, i) for i in c.stack.repo.list_incidents(limit=200)]
    return _render(request, "_rows.html" if fragment == "rows" else "incidents.html", {"rows": rows}, c)


@router.get("/ui/incidents/{incident_id}", response_class=HTMLResponse, include_in_schema=False)
def incident_page(incident_id: str, request: Request, fragment: str = "", c: Container = Depends(get_container)):
    if not _user(request):
        return RedirectResponse("/ui/login")
    d = incident_detail(c, incident_id)
    if d is None:
        return HTMLResponse("incident not found", status_code=404)
    names = {"live": "_live.html"}
    return _render(request, names.get(fragment, "incident.html"), {"d": d}, c)


@router.get("/ui/audit", response_class=HTMLResponse, include_in_schema=False)
def audit_page(request: Request, c: Container = Depends(get_container)):
    if not _user(request):
        return RedirectResponse("/ui/login")
    return _render(request, "audit.html", {"entries": c.stack.repo.list_audit(limit=500)}, c)

from __future__ import annotations

import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from app.api.routes import router as api_router
from app.container import Container
from app.core.config import get_settings
from app.ui.routes import router as ui_router

settings = get_settings()
logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("app")


@asynccontextmanager
async def lifespan(app: FastAPI):
    Path(settings.reports_path).mkdir(parents=True, exist_ok=True)
    container = Container.build(settings)
    app.state.container = container
    container.start()
    if not settings.users():
        log.warning("USERS_JSON is empty: nobody can log in to the console (see .env.example)")
    yield
    container.stop()


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Lab-scale SOC control plane. AI recommends from a fixed catalog; a named human approves; "
                "automation executes and verifies. Nothing changes without an approval bound to exact parameters.",
    lifespan=lifespan,
)

session_secret = settings.session_secret
if not session_secret:
    session_secret = secrets.token_hex(32)
    log.warning("SESSION_SECRET not set: using a random one (sessions reset on restart)")
app.add_middleware(SessionMiddleware, secret_key=session_secret, same_site="strict",
                   https_only=settings.session_https_only, max_age=8 * 3600)
if settings.csv("cors_origins"):
    app.add_middleware(CORSMiddleware, allow_origins=list(settings.csv("cors_origins")), allow_credentials=True,
                       allow_methods=["GET", "POST"], allow_headers=["Content-Type", "X-CSRF-Token", "Authorization"])


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith("/ui") or request.url.path == "/":
        response.headers.setdefault("Content-Security-Policy",
                                    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        response.headers.setdefault("X-Frame-Options", "DENY")
    return response


app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "ui" / "static")), name="static")
app.include_router(api_router, prefix="/api/v1")
app.include_router(ui_router)

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.api.routes import analyze_router
from app.core.config import settings
from app.core.security import security_headers

app = FastAPI(
    title="DocSleuth",
    description="Local-first Document Forensics Workbench",
    version="0.1.0",
    docs_url="/api/docs",
    redoc_url=None,
)

templates = Environment(
    loader=FileSystemLoader("app/templates"),
    autoescape=select_autoescape(["html", "xml"]),
)

app.mount(
    "/static",
    StaticFiles(directory="app/static"),
    name="static",
)

app.include_router(analyze_router)


@app.middleware("http")
async def add_security_headers(
    request: Request,
    call_next,
):
    response = await call_next(request)

    for header, value in security_headers().items():
        response.headers[header] = value

    response.headers["Cache-Control"] = "no-store"

    return response


@app.get("/", response_class=HTMLResponse)
async def home() -> HTMLResponse:
    template = templates.get_template("index.html")

    return HTMLResponse(
        template.render(
            app_name=settings.app_name,
            max_upload_mb=settings.max_upload_mb,
        )
    )


@app.get("/api/health")
async def health() -> dict[str, str]:
    return {
        "status": "ok",
        "application": "DocSleuth",
        "version": "0.1.0",
    }

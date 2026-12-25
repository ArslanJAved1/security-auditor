"""Browser protections: other websites, and code hidden in uploads."""

import re

from fastapi import FastAPI, Request

from app.errors import error_response

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


# Only our own files run: no inline scripts or styles, nothing from elsewhere.
POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)
# FastAPI's API reference is an inline script that loads its viewer from a CDN.
# It shows only the API's own description, never uploads.
DOCS_POLICY = (
    "default-src 'none'; script-src 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
    "font-src https://fonts.gstatic.com; img-src data: https:; connect-src 'self'; "
    "worker-src blob:; base-uri 'none'; frame-ancestors 'none'"
)
DOCS_PATHS = ("/docs", "/redoc")


def register_security_headers(app: FastAPI) -> None:
    @app.middleware("http")
    async def add_headers(request: Request, call_next):
        response = await call_next(request)
        is_docs = request.url.path in DOCS_PATHS
        response.headers["Content-Security-Policy"] = DOCS_POLICY if is_docs else POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        # Scan results are not kept by the browser; page files are rechecked.
        is_api = request.url.path.startswith("/api/")
        response.headers["Cache-Control"] = "no-store" if is_api else "no-cache"
        return response


def _refusal(request: Request, allowed_hosts: set[str]) -> tuple[int, str, str] | None:
    # A hostile site can point its own domain at 127.0.0.1. Its Origin then
    # matches its Host, so the Origin check only works if the Host is ours.
    host = request.headers.get("host", "").lower()
    if re.sub(r":\d+$", "", host) not in allowed_hosts:
        return 400, "unknown_host", "This server does not answer to that host name."
    if request.method in SAFE_METHODS:
        return None
    origin = request.headers.get("origin")
    if origin is not None:
        same = re.fullmatch(r"https?://(.+)", origin.lower())
        allowed = bool(same) and same[1] == host
    else:
        # Browsers always send one of these headers; tools such as curl do not.
        allowed = request.headers.get("sec-fetch-site", "none") in ("same-origin", "none")
    if not allowed:
        return 403, "cross_origin", "Requests from other websites are not allowed."
    return None


def register_origin_check(app: FastAPI, allowed_hosts: str) -> None:
    hosts = {host.strip().lower() for host in allowed_hosts.split(",") if host.strip()}

    @app.middleware("http")
    async def check_origin(request: Request, call_next):
        refusal = _refusal(request, hosts)
        # Answered before any of the body is read.
        return error_response(*refusal) if refusal else await call_next(request)

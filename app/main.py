"""Application factory."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app import VERSION, models  # noqa: F401  (models registers the tables)
from app.ai.review import Reviewer
from app.api import ai_review, health, rules, scans, stats
from app.config import STATIC, Settings
from app.database import Base, make_engine
from app.errors import register_error_handlers
from app.scanner import Scanner
from app.security import register_origin_check, register_security_headers


def create_app(settings: Settings | None = None, ai_client=None) -> FastAPI:
    settings = settings or Settings.from_env()
    engine = make_engine(settings.database_url)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        Base.metadata.create_all(engine)
        yield
        engine.dispose()

    app = FastAPI(
        title="Enterprise Security Guardrail Auditor",
        version=VERSION,
        description="Static security audit of Terraform and CloudFormation files.",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.scanner = Scanner(settings)
    app.state.reviewer = Reviewer(ai_client)
    register_origin_check(app, settings.allowed_hosts)
    register_error_handlers(app)
    register_security_headers(app)  # last, so it also covers errors
    for module in (scans, ai_review, rules, stats, health):
        app.include_router(module.router)
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    return app


app = create_app()

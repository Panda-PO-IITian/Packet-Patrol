"""PacketPatrol FastAPI Application Entrypoint."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse

from app.api.v1.router import api_router
from app.core.config import settings


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application startup and shutdown lifecycle management."""
    from app.db.initialize import load_reference_data
    from app.db.session import engine

    try:
        await load_reference_data()
        yield
    finally:
        await engine.dispose()


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description=settings.DESCRIPTION,
    docs_url=None if settings.ENVIRONMENT == "production" else "/docs",
    redoc_url=None if settings.ENVIRONMENT == "production" else "/redoc",
    openapi_url=None
    if settings.ENVIRONMENT == "production"
    else f"{settings.API_V1_STR}/openapi.json",
    lifespan=lifespan,
)

# CORS configuration
if settings.BACKEND_CORS_ORIGINS:
    origins = (
        settings.BACKEND_CORS_ORIGINS
        if isinstance(settings.BACKEND_CORS_ORIGINS, list)
        else [str(origin).strip() for origin in settings.BACKEND_CORS_ORIGINS.split(",")]
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

# Mount primary API router under /api/v1
app.include_router(api_router, prefix=settings.API_V1_STR)


@app.get(
    "/",
    include_in_schema=False,
    response_class=RedirectResponse,
    status_code=status.HTTP_307_TEMPORARY_REDIRECT,
)
async def root_redirect():
    """Redirect root path to interactive Swagger documentation."""
    return RedirectResponse(
        url=f"{settings.API_V1_STR}/health" if settings.ENVIRONMENT == "production" else "/docs"
    )


@app.get(
    "/health",
    include_in_schema=False,
    response_class=RedirectResponse,
    status_code=status.HTTP_307_TEMPORARY_REDIRECT,
)
async def health_redirect():
    """Redirect top-level /health to /api/v1/health."""
    return RedirectResponse(url=f"{settings.API_V1_STR}/health")


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, exc: RequestValidationError):
    # The default error payload can echo passwords or uploaded material.
    return JSONResponse(
        status_code=422,
        content={"detail": "Invalid request. Check the required fields and their lengths."},
    )


@app.middleware("http")
async def response_policy(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response

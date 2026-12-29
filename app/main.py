
import os
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from urllib.parse import urlsplit
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.api.auth import router as auth_router
from app.api.scan import router as scan_router
from app.limiter import limiter

origin = os.getenv("SC_ORIGIN")
app = FastAPI(docs_url=None if origin else "/docs", redoc_url=None if origin else "/redoc",
              openapi_url=None if origin else "/openapi.json")


@app.middleware("http")
async def protect_browser(request: Request, call_next):
    if request.method == "POST":
        supplied = request.headers.get("origin")
        if (origin and supplied != origin) or (not origin and supplied and supplied not in {
            "http://127.0.0.1:5173", "http://localhost:5173"
        }):
            return JSONResponse({"detail": "Invalid origin"}, status_code=403)
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    if origin:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
    return response

app.state.limiter = limiter
app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin] if origin else [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)


@app.get("/")
def read_root():
    if origin:
        return FileResponse("frontend/dist/index.html")
    return {"message": "SecureCheck is running!"}


app.include_router(auth_router)
app.include_router(scan_router)

if origin:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[urlsplit(origin).hostname])
    app.mount("/assets", StaticFiles(directory="frontend/dist/assets"), name="assets")
    for path in ("/login", "/register", "/privacy", "/history", "/report/{report_id:int}"):
        app.add_api_route(path, read_root, methods=["GET"])

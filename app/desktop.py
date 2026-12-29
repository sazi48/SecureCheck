"""Local browser application. No database or account services are loaded."""
from pathlib import Path
import socket
import sys
import webbrowser

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import uvicorn

from app.models.scan import ScanRequest, ScanResponse
from app.services.scanner import run_scan

DIST = Path(__file__).resolve().parents[1] / "frontend" / "desktop-dist"


def create_app(port: int):
    origin = f"http://127.0.0.1:{port}"
    app = FastAPI(openapi_url=None)

    @app.middleware("http")
    async def local_only(request: Request, call_next):
        if request.headers.get("host") != f"127.0.0.1:{port}":
            return JSONResponse({"detail": "Invalid host"}, 403)
        if request.method == "POST" and (
            request.headers.get("origin") != origin
            or request.headers.get("content-type") != "application/json"
        ):
            return JSONResponse({"detail": "Invalid origin or content type"}, 403)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; connect-src 'self' https://dns.google https://cloudflare-dns.com; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
        )
        return response

    @app.get("/")
    def home():
        return FileResponse(DIST / "index.html")

    @app.post("/api/scan", response_model=ScanResponse)
    def scan(data: ScanRequest):
        return run_scan(data)

    app.mount("/assets", StaticFiles(directory=DIST / "assets", check_dir=False), name="assets")
    return app


def main():
    if not (DIST / "index.html").is_file():
        raise SystemExit("Build the desktop frontend first.")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        app = create_app(port)
        url = f"http://127.0.0.1:{port}/"
        if sys.argv[1:] == ["--window"]:
            print(url, flush=True)
        else:
            print(f"SecureCheck: {url}   Ctrl+C to stop", flush=True)
            webbrowser.open(url)
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, proxy_headers=False))
        server.run(sockets=[listener])


if __name__ == "__main__":
    main()

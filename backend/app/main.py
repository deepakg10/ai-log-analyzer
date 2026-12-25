"""HTTP API. Uploaded logs are analysed in memory and never saved."""

from pathlib import Path

from fastapi import Depends, FastAPI, Form, HTTPException, UploadFile
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .analyzer import analyze
from .config import Settings
from .llm import summarize
from .security import BodySizeLimitMiddleware, RateLimiter, SecurityHeadersMiddleware

FRONTEND = Path(__file__).resolve().parents[2] / "frontend" / "dist"
FORM_OVERHEAD = 10_000  # multipart boundaries and field names


def decode(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):  # Windows tools often write UTF-16
        return data.decode("utf-16", errors="replace")
    if b"\x00" in data[:8_192]:
        raise HTTPException(415, "This looks like a binary file. Upload a plain text log.")
    return data.decode("utf-8-sig", errors="replace")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    app = FastAPI(title="AI Log Analyzer", version="1.0.0", docs_url=None, redoc_url=None)
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_upload_bytes + FORM_OVERHEAD)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.host_list)
    app.add_middleware(SecurityHeadersMiddleware)
    limiter = RateLimiter(settings.rate_limit_per_minute)

    @app.get("/api/health")
    def health() -> dict:
        return {
            "status": "ok",
            "ai_enabled": bool(settings.ollama_model),
            "max_upload_mb": settings.max_upload_mb,
        }

    # A plain function, so FastAPI runs it in a worker thread and other requests are not held up.
    @app.post("/api/analyze", dependencies=[Depends(limiter)])
    def analyze_log(file: UploadFile, use_ai: bool = Form(False)) -> dict:
        data = file.file.read(settings.max_upload_bytes + 1)
        if len(data) > settings.max_upload_bytes:
            raise HTTPException(413, f"The file is larger than {settings.max_upload_mb} MB.")
        text = decode(data)
        if not text.strip():
            raise HTTPException(422, "The log is empty.")
        report = analyze(text, settings.max_lines)
        report["ai"] = summarize(report, settings) if use_ai else None
        return report

    if FRONTEND.is_dir():
        app.mount("/", StaticFiles(directory=FRONTEND, html=True), name="frontend")
    return app


app = create_app()

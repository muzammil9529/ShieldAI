from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

load_dotenv(Path(__file__).resolve().parent.parent / ".env", override=True)

from app.db import init_db  # noqa: E402
from app.routes.deepfake_scan import router as deepfake_scan_router  # noqa: E402
from app.routes.history import router as history_router  # noqa: E402
from app.routes.scam_scan import router as scam_scan_router  # noqa: E402
from app.routes.url_scan import router as url_scan_router  # noqa: E402


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="ShieldAI API",
    description="Multimodal Scam, Phishing & Synthetic Media Threat Analyzer",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_origin_regex=r"https://.*\.vercel\.app",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(url_scan_router)
app.include_router(scam_scan_router)
app.include_router(deepfake_scan_router)
app.include_router(history_router)


@app.get("/api/health")
async def health_check():
    return {"status": "ok", "service": "ShieldAI Backend"}


from fastapi import APIRouter, HTTPException

from app.db import save_scan
from app.models.url_scan import UrlScanRequest, UrlScanResponse
from app.services.url_scanner import scan_url

router = APIRouter(prefix="/api/scan", tags=["URL Scanner"])


@router.post("/url", response_model=UrlScanResponse)
async def scan_url_endpoint(payload: UrlScanRequest) -> UrlScanResponse:
    try:
        result = await scan_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        save_scan(
            module="url",
            input_summary=result.url,
            risk_score=result.risk_score,
            verdict=result.verdict,
            classification=result.verdict,
            summary=result.ai_summary,
            red_flags=result.red_flags,
            details=result.model_dump(),
        )
    except Exception as exc:
        print(f"[ShieldAI][DB] Failed to save URL scan history: {exc}", flush=True)

    return result

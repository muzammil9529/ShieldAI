from fastapi import APIRouter, File, HTTPException, UploadFile

from app.db import save_scan
from app.models.deepfake_scan import DeepfakeScanResponse
from app.services.deepfake_analyzer import MAX_MEDIA_BYTES, analyze_deepfake_media

router = APIRouter(prefix="/api/scan", tags=["Deepfake & Media Analyzer"])


@router.post("/deepfake", response_model=DeepfakeScanResponse)
async def scan_deepfake_endpoint(
    file: UploadFile = File(...),
) -> DeepfakeScanResponse:
    # Read up to MAX_MEDIA_BYTES + 1 to detect oversized uploads safely
    image_bytes = await file.read(MAX_MEDIA_BYTES + 1)
    if len(image_bytes) > MAX_MEDIA_BYTES:
        raise HTTPException(
            status_code=400,
            detail="Uploaded image exceeds the maximum allowed size of 10 MB.",
        )

    try:
        result = await analyze_deepfake_media(
            image_bytes=image_bytes,
            filename=file.filename,
            content_type=file.content_type,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        save_scan(
            module="deepfake",
            input_summary=file.filename or "Uploaded media image",
            risk_score=result.risk_score,
            verdict=result.verdict,
            classification=result.classification,
            summary=result.summary,
            red_flags=result.red_flags,
            details=result.model_dump(),
        )
    except Exception as exc:
        print(f"[ShieldAI][DB] Failed to save deepfake scan history: {exc}", flush=True)

    return result

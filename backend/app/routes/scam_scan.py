from typing import Optional

from fastapi import APIRouter, File, Form, HTTPException, UploadFile

from app.db import save_scan
from app.models.scam_scan import ScamScanResponse
from app.services.scam_analyzer import MAX_IMAGE_BYTES, analyze_scam

router = APIRouter(prefix="/api/scan", tags=["Scam & Screenshot Analyzer"])


@router.post("/scam", response_model=ScamScanResponse)
async def scan_scam_endpoint(
    text: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None),
) -> ScamScanResponse:
    image_bytes: Optional[bytes] = None
    filename: Optional[str] = None
    content_type: Optional[str] = None

    if file is not None and (file.filename or file.content_type):
        filename = file.filename
        content_type = file.content_type
        # Read up to MAX_IMAGE_BYTES + 1 to detect oversized files safely
        image_bytes = await file.read(MAX_IMAGE_BYTES + 1)
        if len(image_bytes) > MAX_IMAGE_BYTES:
            raise HTTPException(
                status_code=400,
                detail="Uploaded image exceeds the maximum allowed size of 5 MB.",
            )

    try:
        result = await analyze_scam(
            text=text,
            image_bytes=image_bytes,
            filename=filename,
            content_type=content_type,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        cleaned_text = (text or "").strip()
        if cleaned_text and filename:
            input_summary = f"{cleaned_text} [{filename}]"
        elif cleaned_text:
            input_summary = cleaned_text
        elif result.extracted_text:
            input_summary = result.extracted_text
        else:
            input_summary = f"Screenshot: {filename or 'uploaded image'}"

        save_scan(
            module="scam",
            input_summary=input_summary,
            risk_score=result.risk_score,
            verdict=result.verdict,
            classification=result.scam_category,
            summary=result.ai_summary,
            red_flags=result.red_flags,
            details=result.model_dump(),
        )
    except Exception as exc:
        print(f"[ShieldAI][DB] Failed to save scam scan history: {exc}", flush=True)

    return result

from typing import Optional

from fastapi import APIRouter, HTTPException, Query

from app.db import clear_all_scans, delete_scan, get_scans, get_stats

router = APIRouter(prefix="/api/history", tags=["Dashboard & History"])


@router.get("")
async def list_history(
    module: Optional[str] = Query(None, description="Filter by module: scam | url | deepfake"),
    verdict: Optional[str] = Query(None, description="Filter by verdict: SAFE | SUSPICIOUS | HIGH RISK"),
    q: Optional[str] = Query(None, description="Search query across input, classification, summary, and red flags"),
    limit: int = Query(50, ge=1, le=200),
):
    items = get_scans(module=module, verdict=verdict, q=q, limit=limit)
    return {"items": items, "count": len(items)}


@router.get("/stats")
async def history_stats():
    return get_stats()


@router.delete("/{scan_id}")
async def remove_history_item(scan_id: int):
    deleted = delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan history record not found.")
    return {"deleted": True, "id": scan_id}


@router.delete("")
async def clear_history():
    deleted_count = clear_all_scans()
    return {"cleared": True, "deleted_count": deleted_count}

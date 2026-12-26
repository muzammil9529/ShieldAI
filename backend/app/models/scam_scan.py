from typing import Literal

from pydantic import BaseModel, Field


class ScamScanResponse(BaseModel):
    input_type: Literal["text", "image", "text+image"]
    risk_score: int = Field(ge=0, le=100)
    verdict: Literal["Safe", "Suspicious", "High Risk"]
    scam_category: str
    manipulation_tactics: list[str]
    red_flags: list[str]
    extracted_text: str | None = None
    extracted_urls: list[str]
    ai_summary: str
    recommended_actions: list[str]

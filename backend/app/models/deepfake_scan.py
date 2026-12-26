from typing import Literal

from pydantic import BaseModel, Field


class ForensicMetadata(BaseModel):
    format: str
    resolution: str
    file_size_kb: float
    color_mode: str
    exif_present: bool
    camera_model: str | None = None
    software_tag: str | None = None
    ai_metadata_found: bool = False
    ai_tags_matched: list[str] = Field(default_factory=list)


class DeepfakeScanResponse(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    verdict: Literal["SAFE", "SUSPICIOUS", "HIGH RISK"]
    classification: str
    summary: str
    red_flags: list[str]
    recommended_actions: list[str]
    forensic_metadata: ForensicMetadata

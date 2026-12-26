from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class UrlScanRequest(BaseModel):
    url: str = Field(..., description="URL to analyze for phishing and threat indicators")

    @field_validator("url")
    @classmethod
    def validate_url_not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("URL cannot be empty.")
        return cleaned


class UrlScanResponse(BaseModel):
    url: str
    final_url: str
    redirect_count: int = Field(ge=0)
    risk_score: int = Field(ge=0, le=100)
    verdict: Literal["Safe", "Suspicious", "High Risk"]
    red_flags: list[str]
    heuristic_checks: list[dict[str, Any]]
    virustotal: dict[str, Any]
    ai_summary: str
    recommended_actions: list[str]

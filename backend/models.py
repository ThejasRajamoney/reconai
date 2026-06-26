from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field


Severity = Literal["critical", "high", "medium", "low", "info"]


class ScanRequest(BaseModel):
    domain: str = Field(..., min_length=1)


class Finding(BaseModel):
    title: str
    severity: Severity
    description: str
    recommendation: str


class ScanReport(BaseModel):
    domain: str
    ip: Optional[str] = None
    subdomains: List[str] = Field(default_factory=list)
    technologies: List[str] = Field(default_factory=list)
    open_ports: List[int] = Field(default_factory=list)
    dns_records: Dict[str, List[str]] = Field(default_factory=dict)
    findings: List[Finding] = Field(default_factory=list)
    risk_score: int = Field(ge=0, le=100)
    summary: str
    scanned_at: str

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from urllib.parse import urlparse

import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from ai import generate_report
from models import ScanReport, ScanRequest
from recon import run_recon


load_dotenv(Path(__file__).with_name(".env"))

app = FastAPI(title="ReconAI API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

HOSTNAME_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]{2,63}$",
    re.IGNORECASE,
)


def normalize_domain(raw_value: str) -> str:
    candidate = (raw_value or "").strip()
    if not candidate:
        raise HTTPException(status_code=422, detail="Domain is required.")

    parsed = urlparse(candidate if "://" in candidate else f"//{candidate}")
    host = parsed.hostname or candidate.split("/")[0].split("?")[0].split("#")[0].split(":")[0]
    host = host.strip().rstrip(".").lower()

    if not HOSTNAME_REGEX.fullmatch(host):
        raise HTTPException(status_code=422, detail="Domain must be a valid hostname.")

    return host


async def run_scan(domain: str) -> ScanReport:
    recon_data = await run_recon(domain)
    recon_data["domain"] = domain
    return await generate_report(recon_data)


@app.get("/api/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/scan", response_model=ScanReport)
async def scan(request: ScanRequest) -> ScanReport:
    domain = normalize_domain(request.domain)
    try:
        return await asyncio.wait_for(run_scan(domain), timeout=45.0)
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=504, detail="Scan timed out after 45 seconds.") from exc


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)

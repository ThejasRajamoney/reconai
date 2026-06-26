from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List

from openai import AsyncOpenAI

from models import Finding, ScanReport


SYSTEM_PROMPT = (
    "You are an expert penetration tester and threat intelligence analyst. "
    "Analyze recon data and produce structured security findings. "
    "Be specific, technical, and actionable. Do not hallucinate vulnerabilities — "
    "only report on what the data shows."
)

VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def _normalize_list(values: Any) -> List[str]:
    if not isinstance(values, list):
        return []
    normalized: List[str] = []
    for value in values:
        if value is None:
            continue
        text = str(value).strip()
        if text:
            normalized.append(text)
    return normalized


def _normalize_dns_records(values: Any) -> Dict[str, List[str]]:
    if not isinstance(values, dict):
        return {}
    records: Dict[str, List[str]] = {}
    for key, entry in values.items():
        items = _normalize_list(entry)
        if items:
            records[str(key)] = items
    return records


def _sanitize_domain(value: Any) -> str:
    text = str(value or "").strip().lower()
    return text


def _build_summary(recon_data: Dict[str, Any]) -> str:
    domain = _sanitize_domain(recon_data.get("domain")) or "the target"
    parts: List[str] = []

    ip = recon_data.get("ip")
    if ip:
        parts.append(f"{domain} resolves to {ip}.")

    subdomains = _normalize_list(recon_data.get("subdomains"))
    if subdomains:
        parts.append(
            f"Certificate transparency records exposed {len(subdomains)} subdomains for this asset.")

    technologies = _normalize_list(recon_data.get("technologies"))
    if technologies:
        parts.append(f"Observed stack signals include {', '.join(technologies[:6])}.")

    dns_records = _normalize_dns_records(recon_data.get("dns_records"))
    if dns_records:
        parts.append(f"DNS enumeration returned {len(dns_records)} record types.")

    if not parts:
        return f"Recon data was collected for {domain}, but no additional AI summary could be derived from the available signals."

    if len(parts) == 1:
        parts.append("No additional AI analysis was available.")

    return " ".join(parts[:3])


def _fallback_findings(recon_data: Dict[str, Any]) -> List[Finding]:
    technologies = _normalize_list(recon_data.get("technologies"))
    subdomains = _normalize_list(recon_data.get("subdomains"))
    findings: List[Finding] = []

    header_findings = {
        "Missing HSTS": (
            "Missing Strict-Transport-Security",
            "medium",
            "The response does not advertise HTTP Strict Transport Security, which weakens downgrade resistance for HTTPS clients.",
            "Enable HSTS with a conservative max-age and includeSubDomains once you have verified all hostnames support HTTPS.",
        ),
        "Missing CSP": (
            "Missing Content Security Policy",
            "medium",
            "No Content-Security-Policy header was observed, leaving the browser without a clear source allowlist.",
            "Deploy a restrictive CSP and iterate toward the least permissive policy that still supports required assets.",
        ),
        "Missing X-Frame-Options": (
            "Missing Clickjacking Defense",
            "medium",
            "No X-Frame-Options header was observed, so framing protections are not explicitly advertised.",
            "Set X-Frame-Options to DENY or SAMEORIGIN, or enforce the same protection through CSP frame-ancestors.",
        ),
        "Missing X-Content-Type-Options": (
            "Missing MIME Sniffing Protection",
            "low",
            "The response does not advertise X-Content-Type-Options: nosniff.",
            "Add X-Content-Type-Options: nosniff to reduce browser MIME sniffing risk.",
        ),
    }

    for indicator, (title, severity, description, recommendation) in header_findings.items():
        if indicator in technologies:
            findings.append(
                Finding(
                    title=title,
                    severity=severity,  # type: ignore[arg-type]
                    description=description,
                    recommendation=recommendation,
                )
            )

    if len(subdomains) >= 10:
        findings.append(
            Finding(
                title="Expanded Certificate Transparency Surface",
                severity="info",
                description=f"{len(subdomains)} subdomains were discovered in certificate transparency data, which expands the visible attack surface.",
                recommendation="Review the exposed hostnames for stale, duplicate, or non-production systems and retire anything unnecessary.",
            )
        )

    if not findings and technologies:
        findings.append(
            Finding(
                title="Observed Technology Exposure",
                severity="info",
                description=f"Fingerprinting exposed the following signals: {', '.join(technologies[:5])}.",
                recommendation="Confirm that the exposed stack and headers are expected for this environment and trim anything unnecessary.",
            )
        )

    return findings


def _fallback_risk_score(recon_data: Dict[str, Any], findings: List[Finding]) -> int:
    technologies = _normalize_list(recon_data.get("technologies"))
    subdomains = _normalize_list(recon_data.get("subdomains"))

    score = 10
    for technology in technologies:
        if technology == "Missing HSTS":
            score += 18
        elif technology == "Missing CSP":
            score += 15
        elif technology == "Missing X-Frame-Options":
            score += 10
        elif technology == "Missing X-Content-Type-Options":
            score += 8

    if len(subdomains) > 15:
        score += 8
    elif len(subdomains) > 5:
        score += 4

    if not recon_data.get("ip"):
        score += 2

    score += min(len(findings) * 4, 20)
    return max(0, min(100, score))


def _strip_code_fences(content: str) -> str:
    stripped = content.strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```(?:json)?\s*", "", stripped)
        stripped = re.sub(r"\s*```$", "", stripped)
    return stripped.strip()


def _parse_json_payload(content: str) -> Dict[str, Any]:
    cleaned = _strip_code_fences(content)
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    match = re.search(r"\{.*\}", cleaned, re.DOTALL)
    if match:
        parsed = json.loads(match.group(0))
        if isinstance(parsed, dict):
            return parsed

    raise ValueError("OpenAI response did not contain valid JSON.")


def _coerce_findings(raw_findings: Any) -> List[Finding]:
    if not isinstance(raw_findings, list):
        return []

    findings: List[Finding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue

        title = str(item.get("title", "")).strip() or "Unspecified finding"
        severity = str(item.get("severity", "info")).strip().lower()
        if severity not in VALID_SEVERITIES:
            severity = "info"
        description = str(item.get("description", "")).strip() or "No description provided."
        recommendation = str(item.get("recommendation", "")).strip() or "Review the observed exposure and apply compensating controls."

        try:
            findings.append(
                Finding(
                    title=title,
                    severity=severity,  # type: ignore[arg-type]
                    description=description,
                    recommendation=recommendation,
                )
            )
        except Exception:
            continue

    return findings


async def generate_report(recon_data: Dict[str, Any]) -> ScanReport:
    normalized_recon = {
        "domain": _sanitize_domain(recon_data.get("domain")),
        "ip": str(recon_data["ip"]).strip() if recon_data.get("ip") else None,
        "subdomains": _normalize_list(recon_data.get("subdomains")),
        "technologies": _normalize_list(recon_data.get("technologies")),
        "open_ports": [int(port) for port in (recon_data.get("open_ports") or []) if str(port).strip().isdigit()],
        "dns_records": _normalize_dns_records(recon_data.get("dns_records")),
    }

    client = AsyncOpenAI(api_key=os.getenv("OPENAI_API_KEY"))
    generated_findings: List[Finding] = []
    generated_summary = _build_summary(normalized_recon)
    generated_score = _fallback_risk_score(normalized_recon, generated_findings)

    try:
        response = await client.chat.completions.create(
            model="gpt-4o",
            temperature=0.2,
            response_format={"type": "json_object"},
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": (
                        "Analyze the following recon data and return ONLY a valid JSON object matching this schema exactly:\n"
                        '{"findings":[{"title":str,"severity":"critical|high|medium|low|info","description":str,"recommendation":str}],"risk_score":int,"summary":str}\n\n'
                        f"Recon data:\n{json.dumps(normalized_recon, indent=2, sort_keys=True, ensure_ascii=False)}"
                    ),
                },
            ],
        )

        content = response.choices[0].message.content if response.choices else ""
        parsed = _parse_json_payload(content or "{}")
        generated_findings = _coerce_findings(parsed.get("findings"))

        risk_score_value = parsed.get("risk_score", generated_score)
        try:
            generated_score = int(risk_score_value)
        except (TypeError, ValueError):
            generated_score = _fallback_risk_score(normalized_recon, generated_findings)
        generated_score = max(0, min(100, generated_score))

        summary_value = parsed.get("summary")
        if isinstance(summary_value, str) and summary_value.strip():
            generated_summary = summary_value.strip()

        if not generated_findings:
            generated_findings = _fallback_findings(normalized_recon)
            if not generated_score:
                generated_score = _fallback_risk_score(normalized_recon, generated_findings)
    except Exception:
        generated_findings = _fallback_findings(normalized_recon)
        generated_score = _fallback_risk_score(normalized_recon, generated_findings)
        generated_summary = _build_summary(normalized_recon)

    return ScanReport(
        domain=normalized_recon["domain"],
        ip=normalized_recon["ip"],
        subdomains=normalized_recon["subdomains"],
        technologies=normalized_recon["technologies"],
        open_ports=normalized_recon["open_ports"],
        dns_records=normalized_recon["dns_records"],
        findings=generated_findings,
        risk_score=generated_score,
        summary=generated_summary,
        scanned_at=datetime.now(timezone.utc).isoformat(),
    )

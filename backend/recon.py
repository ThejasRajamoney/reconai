from __future__ import annotations

import asyncio
import json
from typing import Any, Dict, List

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx


RECORD_TYPES = ("A", "MX", "TXT", "NS", "CNAME")

SERVER_SIGNATURES = {
    "nginx": "Nginx",
    "apache": "Apache",
    "openresty": "OpenResty",
    "cloudflare": "Cloudflare",
    "litespeed": "LiteSpeed",
    "microsoft-iis": "Microsoft IIS",
    "iis": "Microsoft IIS",
    "gunicorn": "Gunicorn",
    "uvicorn": "Uvicorn",
    "waitress": "Waitress",
    "express": "Express",
    "caddy": "Caddy",
    "tomcat": "Tomcat",
    "jetty": "Jetty",
    "php": "PHP",
    "asp.net": "ASP.NET",
    "node.js": "Node.js",
    "node": "Node.js",
}


def _dedupe_preserve_order(values: List[str]) -> List[str]:
    seen: set[str] = set()
    unique: List[str] = []
    for value in values:
        cleaned = value.strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        unique.append(cleaned)
    return unique


def _create_resolver() -> dns.asyncresolver.Resolver:
    resolver = dns.asyncresolver.Resolver(configure=True)
    resolver.lifetime = 5.0
    resolver.timeout = 2.0
    return resolver


def _txt_value(record: Any) -> str:
    if hasattr(record, "strings"):
        parts: List[str] = []
        for chunk in record.strings:
            if isinstance(chunk, bytes):
                parts.append(chunk.decode("utf-8", errors="ignore"))
            else:
                parts.append(str(chunk))
        return "".join(parts).strip()
    return record.to_text().strip('"')


async def _query_records(domain: str, record_type: str) -> List[str]:
    resolver = _create_resolver()
    try:
        answers = await resolver.resolve(domain, record_type)
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        Exception,
    ):
        return []

    records: List[str] = []
    for record in answers:
        if record_type == "A":
            records.append(str(getattr(record, "address", record.to_text())).strip())
        elif record_type == "MX":
            preference = getattr(record, "preference", None)
            exchange = str(getattr(record, "exchange", record.to_text())).rstrip(".")
            if preference is not None:
                records.append(f"{preference} {exchange}")
            else:
                records.append(exchange)
        elif record_type == "TXT":
            records.append(_txt_value(record))
        elif record_type in {"NS", "CNAME"}:
            records.append(record.to_text().rstrip("."))
        else:
            records.append(record.to_text())

    return _dedupe_preserve_order(records)


async def resolve_ip(domain: str) -> str | None:
    records = await _query_records(domain, "A")
    return records[0] if records else None


async def get_dns_records(domain: str) -> Dict[str, List[str]]:
    tasks = [
        _query_records(domain, record_type)
        for record_type in RECORD_TYPES
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    records: Dict[str, List[str]] = {}
    for record_type, result in zip(RECORD_TYPES, results):
        if isinstance(result, Exception):
            continue
        if result:
            records[record_type] = result

    return records


async def get_subdomains(domain: str) -> List[str]:
    url = "https://crt.sh/"
    query = {"q": f"%.{domain}", "output": "json"}
    headers = {"User-Agent": "ReconAI/1.0"}

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(10.0),
            follow_redirects=True,
            verify=False,
            headers=headers,
        ) as client:
            response = await client.get(url, params=query)
    except Exception:
        return []

    if response.status_code != 200:
        return []

    try:
        payload = response.json()
    except ValueError:
        try:
            payload = json.loads(response.text)
        except ValueError:
            return []

    if not isinstance(payload, list):
        return []

    subdomains: List[str] = []
    seen: set[str] = set()
    suffix = f".{domain.lower().rstrip('.')}"
    apex = domain.lower().rstrip('.')

    for entry in payload:
        if not isinstance(entry, dict):
            continue
        raw_values: List[str] = []
        for key in ("name_value", "common_name"):
            value = entry.get(key)
            if isinstance(value, str):
                raw_values.extend(value.splitlines())

        for raw_value in raw_values:
            cleaned = raw_value.strip().lower().rstrip(".")
            if cleaned.startswith("*."):
                cleaned = cleaned[2:]
            if not cleaned or cleaned == apex or not cleaned.endswith(suffix):
                continue
            if cleaned in seen:
                continue
            seen.add(cleaned)
            subdomains.append(cleaned)
            if len(subdomains) >= 20:
                return subdomains

    return subdomains


def _add_technology(technologies: List[str], candidate: str) -> None:
    lowered = candidate.lower()
    for needle, name in SERVER_SIGNATURES.items():
        if needle in lowered and name not in technologies:
            technologies.append(name)


async def get_technologies(domain: str) -> List[str]:
    technologies: List[str] = []
    url = f"https://{domain}"

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(10.0),
            follow_redirects=True,
            verify=False,
            headers={"User-Agent": "ReconAI/1.0"},
        ) as client:
            response = await client.get(url)
    except Exception:
        return technologies

    headers = response.headers
    server = headers.get("server", "")
    powered_by = headers.get("x-powered-by", "")
    generator = headers.get("x-generator", "")

    if server:
        _add_technology(technologies, server)
    if powered_by:
        _add_technology(technologies, powered_by)
        if powered_by.strip() and powered_by.strip() not in technologies:
            technologies.append(powered_by.strip())
    if generator and generator.strip() not in technologies:
        technologies.append(generator.strip())

    hsts = headers.get("strict-transport-security")
    csp = headers.get("content-security-policy")
    x_frame_options = headers.get("x-frame-options")
    x_content_type_options = headers.get("x-content-type-options")

    if hsts:
        technologies.append("HSTS Enabled")
    else:
        technologies.append("Missing HSTS")

    if csp:
        technologies.append("CSP Present")
    else:
        technologies.append("Missing CSP")

    if x_frame_options:
        technologies.append(f"X-Frame-Options: {x_frame_options.strip().upper()}")
    else:
        technologies.append("Missing X-Frame-Options")

    if x_content_type_options:
        technologies.append(f"X-Content-Type-Options: {x_content_type_options.strip().lower()}")
    else:
        technologies.append("Missing X-Content-Type-Options")

    return _dedupe_preserve_order(technologies)


async def run_recon(domain: str) -> Dict[str, Any]:
    ip_result, dns_result, subdomains_result, technologies_result = await asyncio.gather(
        resolve_ip(domain),
        get_dns_records(domain),
        get_subdomains(domain),
        get_technologies(domain),
        return_exceptions=True,
    )

    dns_records = dns_result if isinstance(dns_result, dict) else {}
    ip = ip_result if isinstance(ip_result, str) and ip_result else None

    if not ip:
        a_records = dns_records.get("A") or []
        if a_records:
            ip = a_records[0]

    subdomains = subdomains_result if isinstance(subdomains_result, list) else []
    technologies = technologies_result if isinstance(technologies_result, list) else []

    return {
        "domain": domain,
        "ip": ip,
        "subdomains": subdomains[:20],
        "technologies": technologies,
        "open_ports": [],
        "dns_records": dns_records,
    }

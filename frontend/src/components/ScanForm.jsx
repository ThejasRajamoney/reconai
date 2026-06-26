import React, { useState } from "react";

const DEMO_DOMAIN = "demo.reconai.io";
const API_BASE_URL = (import.meta.env.VITE_API_URL || "").trim().replace(/\/$/, "");

function sleep(ms) {
  return new Promise((resolve) => {
    window.setTimeout(resolve, ms);
  });
}

function normalizeTarget(rawValue) {
  const candidate = rawValue.trim();
  if (!candidate) {
    return "";
  }

  try {
    const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(candidate);
    const url = new URL(hasScheme ? candidate : `https://${candidate}`);
    return url.hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return candidate
      .split("/")[0]
      .split("?")[0]
      .split("#")[0]
      .split(":")[0]
      .toLowerCase()
      .replace(/\.$/, "");
  }
}

function extractErrorMessage(payload, fallbackMessage) {
  if (!payload) {
    return fallbackMessage;
  }

  if (typeof payload === "string") {
    return payload;
  }

  if (typeof payload.detail === "string") {
    return payload.detail;
  }

  if (Array.isArray(payload.detail)) {
    const messages = payload.detail
      .map((item) => item?.msg || item?.message || item?.detail || null)
      .filter(Boolean);
    if (messages.length > 0) {
      return messages.join(" ");
    }
  }

  if (typeof payload.message === "string") {
    return payload.message;
  }

  return fallbackMessage;
}

function createDemoReport() {
  return {
    domain: DEMO_DOMAIN,
    ip: "203.0.113.42",
    subdomains: [
      "api.demo.reconai.io",
      "auth.demo.reconai.io",
      "assets.demo.reconai.io",
      "cdn.demo.reconai.io",
      "mail.demo.reconai.io",
      "status.demo.reconai.io",
      "staging.demo.reconai.io",
      "www.demo.reconai.io",
    ],
    technologies: [
      "Nginx",
      "React",
      "Vite",
      "Missing HSTS",
      "Missing CSP",
      "X-Frame-Options: DENY",
      "X-Content-Type-Options: nosniff",
    ],
    open_ports: [],
    dns_records: {
      A: ["203.0.113.42"],
      MX: ["10 mail.demo.reconai.io"],
      TXT: ["v=spf1 include:_spf.demo.reconai.io ~all"],
      NS: ["ns1.demo.reconai.io", "ns2.demo.reconai.io"],
    },
    findings: [
      {
        title: "Missing Strict-Transport-Security",
        severity: "medium",
        description:
          "The demo profile intentionally omits an HSTS header so the report has a realistic hardening item to highlight.",
        recommendation:
          "Enable Strict-Transport-Security with an appropriate max-age and includeSubDomains policy after confirming HTTPS coverage across the estate.",
      },
      {
        title: "Missing Content Security Policy",
        severity: "medium",
        description:
          "No Content-Security-Policy header is shown in the mock response, leaving the browser without a clear source allowlist.",
        recommendation:
          "Introduce a restrictive CSP and iterate toward the least permissive policy that still supports the application.",
      },
      {
        title: "Expanded Certificate Transparency Surface",
        severity: "info",
        description:
          "The mock scan shows multiple subdomains, which demonstrates how certificate transparency data expands the visible attack surface.",
        recommendation:
          "Review the exposed hostnames for stale, duplicate, or non-production systems and retire anything unnecessary.",
      },
    ],
    risk_score: 74,
    summary:
      "The demo profile resolves cleanly and exposes a moderate attack surface through DNS, certificate transparency data, and header fingerprinting. Missing HSTS and CSP headers elevate the hardening risk, while the subdomain inventory suggests a broad footprint that should be reviewed for stale assets.",
    scanned_at: new Date().toISOString(),
  };
}

function ScanForm({ onScanStart, onScanComplete, onScanError, onClearError }) {
  const [domain, setDomain] = useState("");
  const [inlineError, setInlineError] = useState("");

  const handleChange = (event) => {
    setDomain(event.target.value);
    if (inlineError) {
      setInlineError("");
    }
    if (onClearError) {
      onClearError();
    }
  };

  const handleSubmit = async (event) => {
    event.preventDefault();

    const normalized = normalizeTarget(domain);
    if (!normalized) {
      setInlineError("Enter a domain to start the scan.");
      return;
    }

    setInlineError("");
    onScanStart(normalized);

    if (normalized === DEMO_DOMAIN) {
      await sleep(3000);
      onScanComplete(createDemoReport());
      return;
    }

    try {
      const response = await fetch(`${API_BASE_URL}/api/scan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ domain: normalized }),
      });

      const payload = await response.json().catch(() => null);
      if (!response.ok) {
        throw new Error(
          extractErrorMessage(payload, response.statusText || "The scan request failed."),
        );
      }

      onScanComplete(payload);
    } catch (error) {
      onScanError(error instanceof Error ? error.message : "The scan request failed.");
    }
  };

  return (
    <form className="space-y-4 font-mono" onSubmit={handleSubmit}>
      <div className="space-y-3">
        <input
          aria-label="Target domain"
          autoComplete="off"
          className="block w-full border border-[#1f1f1f] bg-[#111111] px-6 py-4 font-mono text-base text-[#f0ede6] outline-none transition focus:border-[#00ff88] focus:shadow-[0_0_0_1px_rgba(0,255,136,0.35),0_0_18px_rgba(0,255,136,0.18)]"
          placeholder="target.com"
          spellCheck="false"
          value={domain}
          onChange={handleChange}
        />

        {inlineError ? (
          <p className="font-mono text-sm text-[#ff003c]">{inlineError}</p>
        ) : null}
      </div>

      <button
        className="inline-flex w-full items-center justify-center bg-[#00ff88] px-8 py-4 font-mono text-sm font-bold uppercase tracking-[0.28em] text-[#0a0a0a] transition hover:opacity-[0.85] sm:w-auto"
        type="submit"
      >
        INITIATE SCAN
      </button>

      <div className="space-y-2 font-mono text-xs uppercase tracking-[0.25em] text-[#666666]">
        <div># DEMO MODE</div>
        <p className="max-w-2xl normal-case tracking-normal">
          Use <span className="text-[#00ff88]">demo.reconai.io</span> to render a portfolio-ready mock report without hitting the backend.
        </p>
      </div>
    </form>
  );
}

export default ScanForm;

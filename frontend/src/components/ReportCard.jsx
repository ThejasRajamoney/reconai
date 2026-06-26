import React from "react";

import FindingItem from "./FindingItem";

const SEVERITY_ORDER = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const RISK_COLORS = {
  green: "#00ff88",
  orange: "#ff6b00",
  red: "#ff003c",
};

function getRiskColor(score) {
  if (score >= 70) {
    return RISK_COLORS.red;
  }

  if (score >= 40) {
    return RISK_COLORS.orange;
  }

  return RISK_COLORS.green;
}

function formatTimestamp(value) {
  try {
    return new Intl.DateTimeFormat(undefined, {
      dateStyle: "medium",
      timeStyle: "medium",
    }).format(new Date(value));
  } catch {
    return value;
  }
}

function getTechnologyTone(value) {
  if (value.startsWith("Missing ")) {
    return {
      background: "#ff6b0015",
      color: "#ff6b00",
      border: "#ff6b0040",
    };
  }

  if (
    value.includes("Enabled") ||
    value.includes("Present") ||
    value.includes("DENY") ||
    value.includes("SAMEORIGIN") ||
    value.includes("nosniff")
  ) {
    return {
      background: "#00ff8812",
      color: "#00ff88",
      border: "#00ff8840",
    };
  }

  return {
    background: "#111111",
    color: "#f0ede6",
    border: "#1f1f1f",
  };
}

function ReportCard({ report, onNewScan }) {
  const sortedFindings = [...(report.findings || [])].sort(
    (left, right) => (SEVERITY_ORDER[left.severity] ?? 4) - (SEVERITY_ORDER[right.severity] ?? 4),
  );
  const dnsRecords = report.dns_records || {};
  const dnsTypesCount = Object.values(dnsRecords).filter(
    (values) => Array.isArray(values) && values.length > 0,
  ).length;
  const riskColor = getRiskColor(report.risk_score || 0);
  const subdomains = report.subdomains || [];
  const technologies = report.technologies || [];
  const ipAddress = report.ip || "-";
  const scannedAt = formatTimestamp(report.scanned_at);

  return (
    <section className="space-y-8 border border-[#1f1f1f] bg-[#0a0a0a] p-5 shadow-[0_0_50px_rgba(0,255,136,0.05)] sm:p-6">
      <div className="flex items-start justify-between gap-6 border-b border-[#1f1f1f] pb-4">
        <div>
          <div className="font-mono text-xs uppercase tracking-[0.35em] text-[#666666]">
            TARGET DOMAIN
          </div>
          <h2 className="mt-2 break-all font-mono text-2xl font-bold tracking-[0.2em] text-[#f0ede6] sm:text-3xl">
            {report.domain}
          </h2>
        </div>

        <div className="text-right">
          <div className="font-mono text-xs uppercase tracking-[0.35em] text-[#666666]">
            RISK SCORE
          </div>
          <div className="mt-2 font-mono text-3xl font-bold sm:text-4xl" style={{ color: riskColor }}>
            {report.risk_score}
          </div>
        </div>
      </div>

      <div className="border border-[#1f1f1f] bg-[#111111] p-5">
        <div className="font-mono text-xs uppercase tracking-[0.35em] text-[#666666]">
          EXECUTIVE SUMMARY
        </div>
        <p className="mt-4 font-mono text-sm leading-7 text-[#f0ede6] sm:text-base">
          {report.summary}
        </p>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <div className="border border-[#1f1f1f] bg-[#111111] p-4">
          <div className="font-mono text-xs uppercase tracking-[0.3em] text-[#666666]">
            IP Address
          </div>
          <div className="mt-3 break-all font-mono text-sm text-[#f0ede6]">{ipAddress}</div>
        </div>

        <div className="border border-[#1f1f1f] bg-[#111111] p-4">
          <div className="font-mono text-xs uppercase tracking-[0.3em] text-[#666666]">
            Subdomains Found
          </div>
          <div className="mt-3 font-mono text-2xl font-bold text-[#f0ede6]">{subdomains.length}</div>
        </div>

        <div className="border border-[#1f1f1f] bg-[#111111] p-4">
          <div className="font-mono text-xs uppercase tracking-[0.3em] text-[#666666]">
            Technologies Detected
          </div>
          <div className="mt-3 font-mono text-2xl font-bold text-[#f0ede6]">{technologies.length}</div>
        </div>

        <div className="border border-[#1f1f1f] bg-[#111111] p-4">
          <div className="font-mono text-xs uppercase tracking-[0.3em] text-[#666666]">
            DNS Records
          </div>
          <div className="mt-3 font-mono text-2xl font-bold text-[#f0ede6]">{dnsTypesCount}</div>
        </div>
      </div>

      <div className="space-y-4">
        <div className="font-mono text-xs uppercase tracking-[0.35em] text-[#666666]">
          SECURITY FINDINGS
        </div>

        <div className="space-y-4">
          {sortedFindings.length > 0 ? (
            sortedFindings.map((finding, index) => (
              <FindingItem key={`${finding.title}-${index}`} finding={finding} />
            ))
          ) : (
            <div className="border border-[#1f1f1f] bg-[#111111] p-5 font-mono text-sm text-[#666666]">
              No findings were generated for this scan.
            </div>
          )}
        </div>
      </div>

      <details open className="border border-[#1f1f1f] bg-[#111111] p-5">
        <summary className="cursor-pointer font-mono text-xs uppercase tracking-[0.35em] text-[#00ff88]">
          DISCOVERED SUBDOMAINS
        </summary>

        <div className="mt-5">
          {subdomains.length > 0 ? (
            <ul className="grid gap-2 sm:grid-cols-2">
              {subdomains.map((subdomain) => (
                <li key={subdomain} className="break-all font-mono text-xs text-[#f0ede6]">
                  {subdomain}
                </li>
              ))}
            </ul>
          ) : (
            <p className="font-mono text-sm text-[#666666]">No subdomains were discovered.</p>
          )}
        </div>
      </details>

      <div className="space-y-4">
        <div className="font-mono text-xs uppercase tracking-[0.35em] text-[#666666]">
          TECH STACK
        </div>
        <div className="flex flex-wrap gap-2">
          {technologies.length > 0 ? (
            technologies.map((technology) => {
              const tone = getTechnologyTone(technology);
              return (
                <span
                  key={technology}
                  className="inline-flex border px-3 py-1 font-mono text-xs uppercase tracking-[0.2em]"
                  style={{
                    backgroundColor: tone.background,
                    color: tone.color,
                    borderColor: tone.border,
                  }}
                >
                  {technology}
                </span>
              );
            })
          ) : (
            <span className="font-mono text-sm text-[#666666]">No technology fingerprints detected.</span>
          )}
        </div>
      </div>

      <details open className="border border-[#1f1f1f] bg-[#111111] p-5">
        <summary className="cursor-pointer font-mono text-xs uppercase tracking-[0.35em] text-[#00ff88]">
          DNS RECORDS
        </summary>

        <div className="mt-5 overflow-hidden border border-[#1f1f1f]">
          {dnsTypesCount > 0 ? (
            <table className="w-full border-collapse">
              <thead>
                <tr className="border-b border-[#1f1f1f] bg-[#0a0a0a] text-left font-mono text-xs uppercase tracking-[0.25em] text-[#666666]">
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Values</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(dnsRecords).map(([recordType, values]) => (
                  <tr key={recordType} className="border-b border-[#1f1f1f] last:border-b-0">
                    <td className="px-4 py-3 align-top font-mono text-xs uppercase tracking-[0.25em] text-[#00ff88]">
                      {recordType}
                    </td>
                    <td className="px-4 py-3 align-top font-mono text-xs leading-6 text-[#f0ede6]">
                      <div className="whitespace-pre-wrap">{values.join("\n")}</div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <div className="p-4 font-mono text-sm text-[#666666]">No DNS records were collected.</div>
          )}
        </div>
      </details>

      <div className="flex flex-col gap-4 border-t border-[#1f1f1f] pt-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="font-mono text-xs uppercase tracking-[0.3em] text-[#666666]">
          Scan completed at {scannedAt}
        </div>

        <button
          className="inline-flex items-center justify-center bg-[#00ff88] px-6 py-3 font-mono text-xs font-bold uppercase tracking-[0.28em] text-[#0a0a0a] transition hover:opacity-[0.85]"
          type="button"
          onClick={onNewScan}
        >
          NEW SCAN
        </button>
      </div>
    </section>
  );
}

export default ReportCard;

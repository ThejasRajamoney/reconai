import React from "react";

import SeverityBadge from "./SeverityBadge";

const SEVERITY_BORDERS = {
  critical: "#ff003c",
  high: "#ff6b00",
  medium: "#f5a623",
  low: "#3b82f6",
  info: "#6b7280",
};

function FindingItem({ finding }) {
  const color = SEVERITY_BORDERS[finding.severity] || SEVERITY_BORDERS.info;

  return (
    <article
      className="relative border border-[#1f1f1f] bg-[#111111] p-6"
      style={{ borderLeft: `3px solid ${color}` }}
    >
      <div className="mb-4 flex items-start justify-between gap-4">
        <h3 className="pr-4 font-mono text-lg font-bold leading-tight text-[#f0ede6] sm:text-xl">
          {finding.title}
        </h3>
        <div className="shrink-0">
          <SeverityBadge severity={finding.severity} />
        </div>
      </div>

      <p className="font-mono text-sm leading-7 text-[#666666] sm:text-base">
        {finding.description}
      </p>

      <div className="mt-5 space-y-2">
        <div className="font-mono text-xs uppercase tracking-[0.35em] text-[#00ff88]">
          RECOMMENDATION:
        </div>
        <p className="font-mono text-sm leading-7 text-[#f0ede6] sm:text-base">
          {finding.recommendation}
        </p>
      </div>
    </article>
  );
}

export default FindingItem;

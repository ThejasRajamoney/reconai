import React from "react";

const SEVERITY_STYLES = {
  critical: {
    bg: "#ff003c15",
    text: "#ff003c",
    border: "#ff003c40",
  },
  high: {
    bg: "#ff6b0015",
    text: "#ff6b00",
    border: "#ff6b0040",
  },
  medium: {
    bg: "#f5a62315",
    text: "#f5a623",
    border: "#f5a62340",
  },
  low: {
    bg: "#3b82f615",
    text: "#3b82f6",
    border: "#3b82f640",
  },
  info: {
    bg: "#6b728015",
    text: "#6b7280",
    border: "#6b728040",
  },
};

function SeverityBadge({ severity }) {
  const tone = SEVERITY_STYLES[severity] || SEVERITY_STYLES.info;

  return (
    <span
      className="inline-flex items-center border px-2.5 py-1 font-mono text-[0.7rem] tracking-[0.2em]"
      style={{
        backgroundColor: tone.bg,
        color: tone.text,
        borderColor: tone.border,
      }}
    >
      {(severity || "info").toUpperCase()}
    </span>
  );
}

export default SeverityBadge;

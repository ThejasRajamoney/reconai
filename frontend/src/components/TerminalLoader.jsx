import React, { useEffect, useState } from "react";

const LOG_LINES = [
  "[] Initializing recon module...",
  "[] Resolving DNS records for {domain}...",
  "[] Querying crt.sh for subdomains...",
  "[] Fingerprinting technology stack...",
  "[] Analyzing HTTP security headers...",
  "[] Feeding data to AI threat engine...",
  "[*] Generating threat intelligence report...",
];

function TerminalLoader({ domain }) {
  const [completedLines, setCompletedLines] = useState([]);
  const [activeLine, setActiveLine] = useState("");
  const [done, setDone] = useState(false);

  useEffect(() => {
    let cancelled = false;
    let timeoutId = null;
    const renderedLines = LOG_LINES.map((line) => line.replace("{domain}", domain || "target.com"));

    setCompletedLines([]);
    setActiveLine("");
    setDone(false);

    const typeLine = (index) => {
      const line = renderedLines[index];
      const duration = 2500;
      const startTime = Date.now();

      const tick = () => {
        if (cancelled) {
          return;
        }

        const progress = Math.min(1, (Date.now() - startTime) / duration);
        const visibleChars = Math.max(1, Math.ceil(progress * line.length));
        setActiveLine(line.slice(0, visibleChars));

        if (progress < 1) {
          timeoutId = window.setTimeout(tick, 35);
          return;
        }

        setCompletedLines((current) => [...current, line]);
        setActiveLine("");

        if (index + 1 < renderedLines.length) {
          typeLine(index + 1);
        } else {
          setDone(true);
        }
      };

      tick();
    };

    typeLine(0);

    return () => {
      cancelled = true;
      if (timeoutId !== null) {
        window.clearTimeout(timeoutId);
      }
    };
  }, [domain]);

  return (
    <div className="mx-auto flex min-h-[56vh] w-full max-w-3xl items-center justify-center">
      <div className="glow-pulse w-full border border-[#1f1f1f] bg-[#111111] p-6 shadow-[0_0_40px_rgba(0,255,136,0.06)]">
        <div className="mb-4 flex items-center justify-between border-b border-[#1f1f1f] pb-3">
          <span className="font-mono text-xs uppercase tracking-[0.35em] text-[#666666]">
            LIVE TERMINAL
          </span>
          <span className="font-mono text-xs uppercase tracking-[0.3em] text-[#00ff88]">
            {domain || "target.com"}
          </span>
        </div>

        <div className="space-y-2 font-mono text-sm leading-7 text-[#00ff88] sm:text-base">
          {completedLines.map((line, index) => (
            <div key={`${line}-${index}`} className="whitespace-pre-wrap">
              {line}
              {done && index === completedLines.length - 1 && !activeLine ? (
                <span className="terminal-cursor ml-1">▍</span>
              ) : null}
            </div>
          ))}

          {activeLine ? (
            <div className="whitespace-pre-wrap">
              {activeLine}
              <span className="terminal-cursor ml-1">▍</span>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}

export default TerminalLoader;

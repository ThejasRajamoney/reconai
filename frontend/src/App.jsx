import React, { useState } from "react";

import ReportCard from "./components/ReportCard";
import ScanForm from "./components/ScanForm";
import TerminalLoader from "./components/TerminalLoader";

function App() {
  const [scanState, setScanState] = useState("idle");
  const [report, setReport] = useState(null);
  const [error, setError] = useState(null);
  const [activeDomain, setActiveDomain] = useState("");

  const handleScanStart = (domain) => {
    setActiveDomain(domain);
    setError(null);
    setReport(null);
    setScanState("scanning");
  };

  const handleScanComplete = (nextReport) => {
    setReport(nextReport);
    setError(null);
    setScanState("complete");
  };

  const handleScanError = (message) => {
    setError(message);
    setReport(null);
    setScanState("error");
  };

  const handleClearError = () => {
    setError(null);
  };

  const handleReset = () => {
    setScanState("idle");
    setReport(null);
    setError(null);
    setActiveDomain("");
  };

  const showHero = scanState === "idle" || scanState === "error";

  return (
    <div className="min-h-screen bg-[#0a0a0a] text-[#f0ede6]">
      <header className="border-b border-[#1f1f1f]">
        <div className="mx-auto flex w-full max-w-[900px] items-center justify-between px-4 py-4 sm:px-6 lg:px-8">
          <div className="font-mono text-sm font-bold tracking-[0.35em] text-[#f0ede6]">
            RECONAI
          </div>
          <div className="font-mono text-xs uppercase tracking-[0.3em] text-[#666666]">
            v1.0.0
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-[900px] px-4 py-10 sm:px-6 lg:px-8">
        {showHero ? (
          <section className="space-y-8">
            <div className="space-y-5 text-center sm:text-left">
              <p className="font-mono text-xs uppercase tracking-[0.45em] text-[#666666]">
                Passive attack surface intelligence
              </p>
              <h1
                className="glitch inline-block font-mono text-[clamp(3.4rem,14vw,7rem)] font-bold leading-none tracking-[0.22em] text-[#f0ede6]"
                data-text="RECONAI"
              >
                RECONAI
              </h1>
              <p className="max-w-2xl font-mono text-sm uppercase tracking-[0.3em] text-[#00ff88] sm:text-base">
                AI-Powered Attack Surface Intelligence
              </p>
              <p className="max-w-2xl font-mono text-sm text-[#666666] sm:text-base">
                Drop a domain. Get a threat report.
              </p>
            </div>

            {error ? (
              <div className="border border-[#ff003c40] bg-[#ff003c15] p-4 font-mono text-sm text-[#ff003c]">
                [!] {error}
              </div>
            ) : null}

            <ScanForm
              onScanStart={handleScanStart}
              onScanComplete={handleScanComplete}
              onScanError={handleScanError}
              onClearError={handleClearError}
            />
          </section>
        ) : null}

        {scanState === "scanning" ? <TerminalLoader domain={activeDomain} /> : null}

        {scanState === "complete" && report ? (
          <ReportCard report={report} onNewScan={handleReset} />
        ) : null}
      </main>
    </div>
  );
}

export default App;

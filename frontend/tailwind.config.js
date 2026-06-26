export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        terminal: {
          background: "#0a0a0a",
          surface: "#111111",
          border: "#1f1f1f",
          text: "#f0ede6",
          muted: "#666666",
          accent: "#00ff88",
          critical: "#ff003c",
          high: "#ff6b00",
          medium: "#f5a623",
          low: "#3b82f6",
          info: "#6b7280",
        },
      },
      fontFamily: {
        mono: ['"Space Mono"', "monospace"],
      },
    },
  },
  plugins: [],
};

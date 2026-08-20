/** @type {import('tailwindcss').Config} */
export default {
  content: ["./src/renderer/index.html", "./src/renderer/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        base: "#0f1117",
        panel: "#161923",
        elevated: "#1d2130",
        borderline: "#262b3a",
        muted: "#8b93a7",
        accent: "#4f8cff",
        severity: {
          critical: "#ff4d4f",
          high: "#ff8c42",
          medium: "#ffd166",
          low: "#4dabf7",
          informational: "#8b93a7",
        },
      },
    },
  },
  plugins: [],
};

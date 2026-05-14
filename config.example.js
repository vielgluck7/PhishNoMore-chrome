// PhishNoMore — Configuration template
// Copy this file to config.js and fill in your keys.
// config.js is in .gitignore and will never be committed.

const CONFIG = {
  // Google Safe Browsing API v4 key
  // Get one at: https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com
  SAFE_BROWSING_API_KEY: "",

  // Set to true to enable verbose console logging
  DEV_MODE: true,

  // How many sites to keep in the dev-panel history
  HISTORY_LIMIT: 10,

  // Minimum cert age (days) before we flag it
  CERT_AGE_THRESHOLD_DAYS: 30,

  // Score thresholds
  THRESHOLDS: {
    SAFE:       { min: 0,  max: 25,  label: "Safe",            color: "#22c55e" },
    CAUTION:    { min: 26, max: 50,  label: "Caution",         color: "#eab308" },
    SUSPICIOUS: { min: 51, max: 75,  label: "Suspicious",      color: "#f97316" },
    DANGEROUS:  { min: 76, max: 100, label: "Likely Phishing", color: "#ef4444" }
  }
};

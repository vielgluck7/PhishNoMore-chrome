// PhishNoMore — Page Content Scan
// Max contribution: 25 points
//
// This module is called from the BACKGROUND service worker with DOM data
// that was collected and serialised by content.js (since service workers
// cannot access the DOM directly).
//
// Input shape (domData):
// {
//   text:       string   — visible body text (trimmed, lower-cased)
//   metaText:   string   — concatenated meta tag content
//   title:      string   — document.title
//   forms:      { hasLogin: bool, hasPassword: bool }
//   hostname:   string   — window.location.hostname
// }

const ContentScan = (() => {
  const KNOWN_BRANDS = [
    { name: "paypal",      domains: ["paypal.com"] },
    { name: "google",      domains: ["google.com", "google.co.", "google."] },
    { name: "apple",       domains: ["apple.com", "icloud.com"] },
    { name: "microsoft",   domains: ["microsoft.com", "live.com", "outlook.com", "hotmail.com"] },
    { name: "amazon",      domains: ["amazon.com", "amazon.co.", "amazonaws.com"] },
    { name: "facebook",    domains: ["facebook.com", "fb.com", "instagram.com"] },
    { name: "netflix",     domains: ["netflix.com"] },
    { name: "linkedin",    domains: ["linkedin.com"] },
    { name: "twitter",     domains: ["twitter.com", "x.com"] },
    { name: "bank",        domains: [] },  // generic — any domain mismatch counts
    { name: "visa",        domains: ["visa.com"] },
    { name: "mastercard",  domains: ["mastercard.com"] },
    { name: "dropbox",     domains: ["dropbox.com"] },
    { name: "github",      domains: ["github.com", "githubusercontent.com"] }
  ];

  function domainMatchesBrand(hostname, brand) {
    if (brand.domains.length === 0) return false; // generic keyword, no trusted domain
    return brand.domains.some(d => hostname === d || hostname.endsWith("." + d) || hostname.includes(d));
  }

  /**
   * @param {object} domData  Serialised DOM snapshot from content.js
   * @returns {{ score: number, flags: string[], details: object }}
   */
  function run(domData) {
    if (!domData) {
      return { score: 0, flags: ["content-scan-no-data"], details: {} };
    }

    const flags = [];
    let score = 0;

    const { text = "", metaText = "", title = "", forms = {}, hostname = "" } = domData;
    const combined = `${text} ${metaText} ${title}`.toLowerCase();

    const detectedBrands = [];

    // ── 1. Brand mention vs domain mismatch ────────────────────
    for (const brand of KNOWN_BRANDS) {
      if (combined.includes(brand.name)) {
        const onLegitDomain = domainMatchesBrand(hostname, brand);
        if (!onLegitDomain) {
          detectedBrands.push(brand.name);
        }
      }
    }

    if (detectedBrands.length > 0) {
      score += Math.min(detectedBrands.length * 8, 16);
      flags.push(`brand-mismatch: ${detectedBrands.join(", ")}`);
    }

    // ── 2. Login form present + brand mismatch ──────────────────
    const hasLoginForm = forms.hasLogin || forms.hasPassword;
    if (hasLoginForm && detectedBrands.length > 0) {
      score += 9;
      flags.push("login-form-with-brand-mismatch");
    } else if (hasLoginForm) {
      // Login form alone is only mildly suspicious (lots of legit sites have them)
      score += 2;
      flags.push("login-form-present (informational)");
    }

    // ── 3. Password field on HTTP ────────────────────────────────
    // (hostname check for http is handled by sslCheck; we reinforce here)
    if (forms.hasPassword && !hostname.startsWith("https")) {
      score += 5;
      flags.push("password-field-on-insecure-page");
    }

    score = Math.min(score, 25);
    return {
      score,
      flags,
      details: { detectedBrands, hasLoginForm, hostname }
    };
  }

  return { run };
})();

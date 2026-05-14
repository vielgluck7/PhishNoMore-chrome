// PhishNoMore — SSL / TLS Certificate check
// Max contribution: 25 points
//
// Chrome MV3 has no API that exposes raw certificate metadata (issuer, dates).
// We detect SSL failures passively: background.js listens to
// chrome.webNavigation.onErrorOccurred, which fires with specific error codes
// (e.g. net::ERR_CERT_DATE_INVALID) when Chrome rejects a certificate.
// No outbound request is made — zero IP leakage to the target server.
//
// certInfo shape (from background.js onErrorOccurred listener):
// {
//   isHttps:   boolean
//   sslError:  string | null   — Chrome error code, e.g. "net::ERR_CERT_DATE_INVALID"
//   probeOk:   false           — present when an error was recorded
//   // Optional fields if ever populated by a richer API:
//   issuer?:   string
//   validFrom?: number  (epoch ms)
//   validTo?:   number  (epoch ms)
// }

const SslCheck = (() => {
  const FINANCIAL_BRANDS = [
    "paypal", "bank", "visa", "mastercard", "amex",
    "chase", "wellsfargo", "citibank", "barclays", "hsbc"
  ];

  const LE_ISSUERS = ["let's encrypt", "letsencrypt", "r3", "e1", "e2", "r10", "r11"];

  function run(urlString, certInfo) {
    const flags = [];
    let score = 0;

    let parsed;
    try {
      parsed = new URL(urlString);
    } catch {
      return { score: 0, flags: ["invalid-url"], details: {} };
    }

    const isHttps = parsed.protocol === "https:";
    const hostname = parsed.hostname.toLowerCase();

    // ── 1. Not HTTPS at all ─────────────────────────────────────
    if (!isHttps) {
      score += 20;
      flags.push("no-https");
      return { score: Math.min(score, 25), flags, details: { isHttps: false } };
    }

    if (!certInfo) {
      return {
        score: 0,
        flags: ["cert-info-unavailable"],
        details: { isHttps: true, note: "probe did not run yet" }
      };
    }

    // ── 2. Chrome reported an SSL error via onErrorOccurred ─────
    // probeOk === false means Chrome rejected the cert before the page loaded.
    // sslError contains the specific Chrome error code.
    if (certInfo.probeOk === false) {
      score += 20;
      const code = certInfo.sslError || "unknown";
      flags.push(`ssl-error (${code})`);
    }

    // ── 3–5. Rich cert metadata (issuer, dates) — used when available ────
    // These fields are populated by a future API; probe-only mode skips them.
    const issuerLower = (certInfo.issuer || "").toLowerCase();

    if (certInfo.validFrom) {
      const ageDays = (Date.now() - certInfo.validFrom) / (1000 * 60 * 60 * 24);
      if (ageDays < 30) {
        score += 10;
        flags.push(`fresh-cert (${Math.round(ageDays)} days old)`);
      }
    }

    const isLE = issuerLower && LE_ISSUERS.some(le => issuerLower.includes(le));
    const isFinancialLooking = FINANCIAL_BRANDS.some(brand => hostname.includes(brand));
    if (isLE && isFinancialLooking) {
      score += 15;
      flags.push("lets-encrypt-on-financial-looking-domain");
    } else if (isLE) {
      flags.push("lets-encrypt-issuer (informational)");
    }

    if (certInfo.validTo && certInfo.validTo < Date.now()) {
      score += 10;
      flags.push("cert-expired");
    }

    score = Math.min(score, 25);
    return { score, flags, details: { isHttps, ...certInfo } };
  }

  return { run };
})();

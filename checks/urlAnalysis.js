// PhishNoMore — URL Analysis check (pure JS, no network)
// Max contribution: 25 points

const UrlAnalysis = (() => {
  // Letters that scammers commonly substitute with numbers
  const HOMOGLYPHS = { "0": "o", "1": ["i", "l"], "3": "e", "4": "a", "5": "s", "6": "g", "8": "b" };

  // Keywords that frequently appear in phishing URLs
  const SUSPICIOUS_KEYWORDS = [
    "verify", "secure", "login", "update", "confirm",
    "account", "banking", "signin", "webscr", "cmd=",
    "password", "credential", "authenticate", "validation"
  ];

  // Brands that should only appear as the eTLD+1 root domain
  const KNOWN_BRANDS = [
    "paypal", "google", "apple", "microsoft", "amazon",
    "facebook", "instagram", "twitter", "netflix", "linkedin",
    "bank", "visa", "mastercard", "amex", "chase", "wellsfargo",
    "citibank", "barclays", "hsbc", "dropbox", "github"
  ];

  /**
   * Extract eTLD+1 root domain from a hostname.
   * This is a lightweight heuristic (not a full public suffix list).
   * e.g. "paypal.suspicious.com" → root = "suspicious.com"
   */
  function getRootDomain(hostname) {
    const parts = hostname.split(".");
    if (parts.length <= 2) return hostname;
    return parts.slice(-2).join(".");
  }

  /** Replace homoglyphs in a string so we can spot impersonation */
  function normaliseHomoglyphs(str) {
    let out = str.toLowerCase();
    for (const [digit, letters] of Object.entries(HOMOGLYPHS)) {
      const targets = Array.isArray(letters) ? letters : [letters];
      for (const letter of targets) {
        out = out.split(digit).join(letter);
      }
    }
    return out;
  }

  /**
   * Run all URL-based checks.
   * @param {string} urlString  Full page URL string
   * @returns {{ score: number, flags: string[], details: object }}
   */
  function run(urlString) {
    const flags = [];
    let score = 0;

    let parsed;
    try {
      parsed = new URL(urlString);
    } catch {
      return { score: 0, flags: ["invalid-url"], details: {} };
    }

    const hostname = parsed.hostname.toLowerCase();
    const root = getRootDomain(hostname);
    const fullUrl = urlString.toLowerCase();
    const normalisedHost = normaliseHomoglyphs(hostname);
    const subdomainPart = hostname.slice(0, hostname.length - root.length - 1); // everything before root

    // ── 1. Domain character length ──────────────────────────────
    if (hostname.length > 30) {
      score += 5;
      flags.push(`long-domain (${hostname.length} chars)`);
    }

    // ── 2. Numbers substituting letters ────────────────────────
    // Check if the normalised host differs from the raw host AND matches a brand
    const hasDigitSubstitution = /[0-9]/.test(hostname) && KNOWN_BRANDS.some(brand => normalisedHost.includes(brand));
    if (hasDigitSubstitution) {
      score += 8;
      flags.push("digit-substitution-for-brand");
    }

    // ── 3. Brand in subdomain / path but not root domain ───────
    for (const brand of KNOWN_BRANDS) {
      const rootHasBrand = root.startsWith(brand + ".") || root === brand + ".com" ||
                           root === brand + ".net" || root === brand + ".org" ||
                           root.replace(/\.[a-z]{2,6}$/, "") === brand;
      const urlHasBrand = fullUrl.includes(brand);

      if (urlHasBrand && !rootHasBrand) {
        score += 10;
        flags.push(`brand-in-url-not-root-domain (${brand})`);
        break; // count once even if multiple brands found
      }
    }

    // ── 4. Excessive subdomains (>3 levels) ────────────────────
    const levels = hostname.split(".").length;
    if (levels > 4) {
      score += 5;
      flags.push(`excessive-subdomains (${levels} levels)`);
    }

    // ── 5. Suspicious keywords in URL ──────────────────────────
    const foundKeywords = SUSPICIOUS_KEYWORDS.filter(kw => fullUrl.includes(kw));
    if (foundKeywords.length > 0) {
      // Scale: 1 keyword = 3pts, each additional = +1, cap at 7
      const kwScore = Math.min(3 + (foundKeywords.length - 1), 7);
      score += kwScore;
      flags.push(`suspicious-keywords: ${foundKeywords.join(", ")}`);
    }

    // Cap at 25
    score = Math.min(score, 25);

    return {
      score,
      flags,
      details: { hostname, root, levels, foundKeywords }
    };
  }

  return { run };
})();

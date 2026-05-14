// PhishNoMore — Google Safe Browsing Lookup API v4
// Max contribution: 25 points
//
// Requires CONFIG.SAFE_BROWSING_API_KEY to be set in config.js.
// If the key is missing or the request fails, returns score=0 and notes it.

const SafeBrowsing = (() => {
  const API_BASE = "https://safebrowsing.googleapis.com/v4/threatMatches:find";

  const THREAT_TYPES = [
    "MALWARE",
    "SOCIAL_ENGINEERING",   // phishing
    "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION"
  ];

  const SCORE_MAP = {
    SOCIAL_ENGINEERING: 25,
    MALWARE: 22,
    UNWANTED_SOFTWARE: 15,
    POTENTIALLY_HARMFUL_APPLICATION: 15
  };

  /**
   * Query Safe Browsing for the given URL.
   * @param {string} urlString
   * @returns {Promise<{ score: number, flags: string[], details: object }>}
   */
  async function run(urlString) {
    // Check config availability
    if (typeof CONFIG === "undefined" || !CONFIG.SAFE_BROWSING_API_KEY) {
      return {
        score: 0,
        flags: ["safe-browsing-api-key-not-configured"],
        details: { skipped: true }
      };
    }

    const apiKey = CONFIG.SAFE_BROWSING_API_KEY;

    const body = {
      client: { clientId: "phishnomorex", clientVersion: "1.0.0" },
      threatInfo: {
        threatTypes: THREAT_TYPES,
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url: urlString }]
      }
    };

    try {
      const resp = await fetch(`${API_BASE}?key=${apiKey}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(5000)
      });

      if (!resp.ok) {
        return {
          score: 0,
          flags: [`safe-browsing-api-error (HTTP ${resp.status})`],
          details: { httpStatus: resp.status }
        };
      }

      const data = await resp.json();

      // No matches → clean
      if (!data.matches || data.matches.length === 0) {
        return { score: 0, flags: [], details: { result: "clean" } };
      }

      // Pick the highest-scoring threat found
      let maxScore = 0;
      const foundThreats = [];
      for (const match of data.matches) {
        const t = match.threatType;
        foundThreats.push(t);
        maxScore = Math.max(maxScore, SCORE_MAP[t] || 10);
      }

      const uniqueThreats = [...new Set(foundThreats)];
      return {
        score: Math.min(maxScore, 25),
        flags: uniqueThreats.map(t => `safe-browsing:${t.toLowerCase()}`),
        details: { threats: uniqueThreats, raw: data.matches }
      };
    } catch (err) {
      // Network error, timeout, etc. — degrade gracefully
      return {
        score: 0,
        flags: [`safe-browsing-unavailable (${err.message})`],
        details: { error: err.message }
      };
    }
  }

  return { run };
})();

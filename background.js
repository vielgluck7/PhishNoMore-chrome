// PhishNoMore — Background Service Worker (MV3)
// Coordinates all checks, manages the toolbar badge, caches results.

importScripts("config.js", "logger.js", "checks/urlAnalysis.js", "checks/sslCheck.js", "checks/safeBrowsing.js", "checks/contentScan.js");

// ── State ──────────────────────────────────────────────────────────────────
// tabId → { url, result, certInfo, domData, status }
const tabState = new Map();

// Circular history for dev panel (most recent first)
let siteHistory = [];

// ── Badge helpers ──────────────────────────────────────────────────────────
function scoreToColor(score) {
  if (score <= 25) return "#22c55e";
  if (score <= 50) return "#eab308";
  if (score <= 75) return "#f97316";
  return "#ef4444";
}

function scoreToLabel(score) {
  if (score <= 25) return "OK";
  if (score <= 50) return "?";
  if (score <= 75) return "!";
  return "!!";
}

function setBadge(tabId, score) {
  const color = scoreToColor(score);
  const text  = scoreToLabel(score);
  chrome.action.setBadgeBackgroundColor({ tabId, color });
  chrome.action.setBadgeText({ tabId, text });
}

function clearBadge(tabId) {
  chrome.action.setBadgeText({ tabId, text: "…" });
  chrome.action.setBadgeBackgroundColor({ tabId, color: "#64748b" });
}

// ── SSL error codes Chrome emits on webNavigation.onErrorOccurred ──────────
// We listen passively — no outbound request, no IP leakage.
const SSL_ERROR_CODES = new Set([
  "net::ERR_CERT_DATE_INVALID",
  "net::ERR_CERT_AUTHORITY_INVALID",
  "net::ERR_CERT_COMMON_NAME_INVALID",
  "net::ERR_CERT_REVOKED",
  "net::ERR_CERT_INVALID",
  "net::ERR_CERT_WEAK_SIGNATURE_ALGORITHM",
  "net::ERR_CERT_NON_UNIQUE_NAME",
  "net::ERR_SSL_PROTOCOL_ERROR",
  "net::ERR_BAD_SSL_CLIENT_AUTH_CERT",
  "net::ERR_SSL_VERSION_OR_CIPHER_MISMATCH"
]);

// ── Main analysis pipeline ─────────────────────────────────────────────────
async function runChecks(tabId, url) {
  clearBadge(tabId);

  const state = tabState.get(tabId) || {};
  state.url = url;
  state.status = "running";
  tabState.set(tabId, state);

  // --- 1. URL Analysis (sync) ---
  const t0 = Date.now();
  const urlResult = UrlAnalysis.run(url);
  Logger.logCheck("URL Analysis", url, urlResult, Date.now() - t0);

  // --- 2. SSL Check (uses certInfo passively collected by onErrorOccurred) ---
  const t1 = Date.now();
  const sslResult = SslCheck.run(url, state.certInfo || null);
  Logger.logCheck("SSL Check", url, sslResult, Date.now() - t1);

  // --- 3. Safe Browsing (async network call) ---
  const t2 = Date.now();
  const sbResult = await SafeBrowsing.run(url);
  Logger.logCheck("Safe Browsing", url, sbResult, Date.now() - t2);

  // --- 4. Content Scan (uses domData pushed by content.js) ---
  const t3 = Date.now();
  const csResult = ContentScan.run(state.domData || null);
  Logger.logCheck("Content Scan", url, csResult, Date.now() - t3);

  // --- Aggregate ---
  const breakdown = {
    "URL Analysis":  urlResult,
    "SSL Check":     sslResult,
    "Safe Browsing": sbResult,
    "Content Scan":  csResult
  };

  const totalScore = Math.min(
    urlResult.score + sslResult.score + sbResult.score + csResult.score,
    100
  );

  Logger.logResult(url, totalScore, breakdown);

  const finalResult = { url, totalScore, breakdown, ts: Date.now() };
  state.result = finalResult;
  state.status = "done";
  tabState.set(tabId, state);

  setBadge(tabId, totalScore);

  siteHistory.unshift({ url, totalScore, ts: Date.now() });
  const limit = (typeof CONFIG !== "undefined" && CONFIG.HISTORY_LIMIT) || 10;
  siteHistory = siteHistory.slice(0, limit);

  chrome.storage.local.set({ siteHistory });

  return finalResult;
}

// ── Event listeners ────────────────────────────────────────────────────────

// Passively catch SSL errors Chrome already detected — no outbound request needed.
// This fires when the user hits Chrome's "Your connection is not private" page.
chrome.webNavigation.onErrorOccurred.addListener((details) => {
  if (details.frameId !== 0) return;
  if (!SSL_ERROR_CODES.has(details.error)) return;

  const { tabId, url, error } = details;
  Logger.warn(`SSL error on tab ${tabId}: ${error} — ${url}`);

  const state = tabState.get(tabId) || {};
  state.certInfo = { isHttps: true, sslError: error, probeOk: false };
  tabState.set(tabId, state);

  // Run checks immediately so the badge reflects the SSL failure
  // even though the page never completed loading.
  runChecks(tabId, url);
});

// Kick off analysis when navigation completes successfully
chrome.webNavigation.onCompleted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const { tabId, url } = details;
  if (!url || url.startsWith("chrome://") || url.startsWith("chrome-extension://")) return;

  const existing = tabState.get(tabId) || {};
  // Preserve certInfo if onErrorOccurred already set it for this URL,
  // otherwise reset it (new page, fresh state).
  const certInfo = (existing.certInfo && existing.url === url) ? existing.certInfo : null;
  tabState.set(tabId, { ...existing, domData: null, certInfo });

  await runChecks(tabId, url);
});

// Re-run on SPA navigation (history.pushState)
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete") return;
  if (!tab.url || tab.url.startsWith("chrome://") || tab.url.startsWith("chrome-extension://")) return;

  const state = tabState.get(tabId);
  if (state && state.url === tab.url) return;

  await runChecks(tabId, tab.url);
});

// Receive DOM data from content.js
chrome.runtime.onMessage.addListener((message, sender) => {
  if (message.type !== "DOM_DATA") return;
  const tabId = sender.tab && sender.tab.id;
  if (tabId == null) return;

  const state = tabState.get(tabId) || {};
  state.domData = message.payload;
  tabState.set(tabId, state);

  if (state.result) {
    const t = Date.now();
    const csResult = ContentScan.run(message.payload);
    Logger.logCheck("Content Scan (late)", state.url, csResult, Date.now() - t);

    state.result.breakdown["Content Scan"] = csResult;
    const newTotal = Math.min(
      Object.values(state.result.breakdown).reduce((s, r) => s + r.score, 0),
      100
    );
    state.result.totalScore = newTotal;
    tabState.set(tabId, state);
    setBadge(tabId, newTotal);
  }
});

// Respond to popup requests
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "GET_RESULT") {
    const { tabId } = message;
    const state = tabState.get(tabId);
    sendResponse({ result: state ? state.result : null });
    return true;
  }

  if (message.type === "GET_HISTORY") {
    sendResponse({ history: siteHistory });
    return true;
  }
});

Logger.info("Background service worker started.");

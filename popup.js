// PhishNoMore — Popup UI logic

// ── Human-readable flag descriptions ────────────────────────────────────────
const FLAG_DESCRIPTIONS = {
  // URL Analysis
  "invalid-url":                        "The page URL could not be parsed.",
  "long-domain":                        "The domain name is unusually long (>30 chars), which is common in phishing URLs.",
  "digit-substitution-for-brand":       "Numbers appear to be substituting brand-name letters (e.g. paypa1.com).",
  "brand-in-url-not-root-domain":       "A trusted brand name appears in the URL but is NOT the actual root domain.",
  "excessive-subdomains":               "More than 4 subdomain levels — a common trick to bury the real domain.",
  "suspicious-keywords":                "The URL contains words often used to fake legitimacy (login, verify, secure…).",

  // SSL
  "no-https":                           "Page is served over plain HTTP — passwords and data are sent unencrypted.",
  "ssl-error":                          "Chrome rejected this site's SSL certificate before the page loaded — expired, self-signed, revoked, or hostname mismatch.",
  "cert-info-unavailable":              "Certificate details could not be retrieved (navigation may still be in progress).",
  "fresh-cert":                         "Certificate was issued less than 30 days ago — phishing sites are often freshly registered.",
  "lets-encrypt-on-financial-looking-domain": "A free Let's Encrypt cert on a domain that appears to impersonate a financial institution.",
  "lets-encrypt-issuer (informational)":"Certificate issued by Let's Encrypt — free certs are widely abused by phishing sites.",
  "cert-expired":                       "The SSL certificate is expired.",

  // Safe Browsing
  "safe-browsing-api-key-not-configured": "Safe Browsing check skipped — add your API key to config.js.",
  "safe-browsing:social_engineering":   "Google Safe Browsing flagged this URL as a social engineering / phishing page.",
  "safe-browsing:malware":              "Google Safe Browsing flagged this URL as a malware distribution site.",
  "safe-browsing:unwanted_software":    "Google Safe Browsing flagged this URL as serving unwanted software.",
  "safe-browsing:potentially_harmful_application": "Google Safe Browsing flagged this URL as potentially harmful.",
  "safe-browsing-unavailable":          "Safe Browsing API request failed (network error or timeout).",

  // Content Scan
  "content-scan-no-data":              "Page content scan did not run (content script may not have loaded yet).",
  "brand-mismatch":                    "The page mentions a trusted brand name, but you are NOT on that brand's domain.",
  "login-form-with-brand-mismatch":    "There is a login/password form AND a brand name that doesn't match this domain — high phishing indicator.",
  "login-form-present (informational)":"Page contains a login form (informational only).",
  "password-field-on-insecure-page":   "A password input field was found on an HTTP (non-HTTPS) page."
};

function describeFlag(flag) {
  // Try exact match first, then prefix match
  if (FLAG_DESCRIPTIONS[flag]) return FLAG_DESCRIPTIONS[flag];
  for (const [key, desc] of Object.entries(FLAG_DESCRIPTIONS)) {
    if (flag.startsWith(key.replace(" (informational)", ""))) return desc;
  }
  return flag; // fallback: show raw flag
}

// ── Score → visual helpers ────────────────────────────────────────────────
function scoreClass(score) {
  if (score <= 25) return "green";
  if (score <= 50) return "yellow";
  if (score <= 75) return "orange";
  return "red";
}

function scoreLabel(score) {
  if (score <= 25) return "Safe";
  if (score <= 50) return "Caution";
  if (score <= 75) return "Suspicious";
  return "Likely Phishing";
}

function scoreEmoji(score) {
  if (score <= 25) return "✅";
  if (score <= 50) return "⚠️";
  if (score <= 75) return "🟠";
  return "🚨";
}

// ── Tab switching ─────────────────────────────────────────────────────────
document.querySelectorAll(".tab-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".tab-pane").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");

    if (btn.dataset.tab === "dev") renderHistory();
  });
});

// ── Render helpers ────────────────────────────────────────────────────────
function renderResult(result) {
  const loadingEl = document.getElementById("loading-state");
  const resultEl  = document.getElementById("result-view");
  const errorEl   = document.getElementById("error-state");

  loadingEl.style.display = "none";
  errorEl.style.display   = "none";
  resultEl.style.display  = "block";

  const { totalScore, breakdown, url } = result;
  const cls = scoreClass(totalScore);

  document.getElementById("header-url").textContent = url;

  // Risk badge
  const badge = document.getElementById("risk-badge");
  badge.textContent = scoreEmoji(totalScore);
  badge.classList.add(`border-${cls}`);

  document.getElementById("risk-label").textContent = scoreLabel(totalScore);
  document.getElementById("risk-label").classList.add(`color-${cls}`);
  document.getElementById("risk-score").textContent = `Total risk score: ${totalScore} / 100`;

  // Score bar
  const fill = document.getElementById("score-bar-fill");
  fill.style.width = `${totalScore}%`;
  fill.classList.add(`bg-${cls}`);

  // Check cards
  const container = document.getElementById("checks-container");
  container.innerHTML = "";

  for (const [name, res] of Object.entries(breakdown)) {
    const card = document.createElement("div");
    card.className = "check-card";

    const cCls = scoreClass(res.score);

    const header = document.createElement("div");
    header.className = "check-header";
    header.innerHTML = `
      <span class="check-name">${name}</span>
      <span class="check-score color-${cCls}">${res.score} / 25</span>
    `;
    card.appendChild(header);

    if (res.flags && res.flags.length > 0) {
      const ul = document.createElement("ul");
      ul.className = "flag-list";
      for (const flag of res.flags) {
        const li = document.createElement("li");
        const span = document.createElement("span");
        span.className = "flag-description";
        span.textContent = describeFlag(flag);
        li.appendChild(span);
        ul.appendChild(li);
      }
      card.appendChild(ul);
    } else {
      const clean = document.createElement("div");
      clean.style.cssText = "font-size:11px;color:var(--green);margin-top:3px;";
      clean.textContent = "No issues detected.";
      card.appendChild(clean);
    }

    container.appendChild(card);
  }
}

function renderHistory() {
  chrome.runtime.sendMessage({ type: "GET_HISTORY" }, (resp) => {
    const container = document.getElementById("history-container");
    const history = (resp && resp.history) || [];

    if (history.length === 0) {
      container.innerHTML = '<div class="state-msg">No history yet.</div>';
      return;
    }

    const table = document.createElement("table");
    table.className = "history-table";
    table.innerHTML = `
      <thead>
        <tr>
          <th>URL</th>
          <th>Score</th>
          <th>Time</th>
        </tr>
      </thead>
      <tbody id="history-body"></tbody>
    `;
    container.innerHTML = "";
    container.appendChild(table);

    const tbody = table.querySelector("#history-body");
    for (const entry of history) {
      const cls = scoreClass(entry.totalScore);
      const time = new Date(entry.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

      const tdUrl = document.createElement("td");
      tdUrl.className = "history-url";
      tdUrl.setAttribute("title", entry.url);
      tdUrl.textContent = entry.url;

      const pill = document.createElement("span");
      pill.className = `score-pill bg-${cls}`;
      pill.textContent = entry.totalScore;
      const tdScore = document.createElement("td");
      tdScore.appendChild(pill);

      const tdTime = document.createElement("td");
      tdTime.style.cssText = "color:var(--muted);white-space:nowrap";
      tdTime.textContent = time;

      const tr = document.createElement("tr");
      tr.appendChild(tdUrl);
      tr.appendChild(tdScore);
      tr.appendChild(tdTime);
      tbody.appendChild(tr);
    }
  });
}

// ── Bootstrap ─────────────────────────────────────────────────────────────
chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  const tab = tabs[0];
  if (!tab) {
    showError();
    return;
  }

  document.getElementById("header-url").textContent = tab.url || "—";

  chrome.runtime.sendMessage({ type: "GET_RESULT", tabId: tab.id }, (resp) => {
    if (chrome.runtime.lastError || !resp || !resp.result) {
      // Analysis not ready yet — show loading, retry once after 1.5s
      setTimeout(() => {
        chrome.runtime.sendMessage({ type: "GET_RESULT", tabId: tab.id }, (resp2) => {
          if (resp2 && resp2.result) {
            renderResult(resp2.result);
          } else {
            showError();
          }
        });
      }, 1500);
      return;
    }
    renderResult(resp.result);
  });
});

function showError() {
  document.getElementById("loading-state").style.display = "none";
  document.getElementById("result-view").style.display  = "none";
  document.getElementById("error-state").style.display  = "block";
}

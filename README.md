# PhishNoMore

A Manifest V3 Chrome extension that performs multi-signal phishing detection on every page you visit — no AI, no build tools, just plain files.

---

## Quick start

1. **Clone / download** this folder to your machine.
2. Open Chrome and navigate to `chrome://extensions`.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select this folder.
5. The PhishNoMore icon appears in your toolbar. Visit any website and click it.

---

## Optional: enable Google Safe Browsing

The Safe Browsing check is skipped by default because it needs an API key.

1. Go to [Google Cloud Console → Safe Browsing API](https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com).
2. Create a project (or use an existing one), enable the API, and create an **API key** (unrestricted key is fine for personal use — restrict to your extension ID in production).
3. Open `config.js` and paste your key:
   ```js
   SAFE_BROWSING_API_KEY: "YOUR_KEY_HERE",
   ```
4. Go back to `chrome://extensions` and click the **refresh** icon on the PhishNoMore card.

---

## How it works

Every time you navigate to a page the background service worker runs four independent checks in parallel and combines their scores into a 0–100 risk total.

| Check | Max score | Method |
|---|---|---|
| URL Analysis | 25 | Pure JS — inspects domain length, homoglyph substitution, brand-in-URL patterns, subdomain depth, suspicious keywords |
| SSL Check | 25 | Inspects cert issuer and age cached by the background worker; flags fresh certs and Let's Encrypt on financial-looking domains |
| Safe Browsing | 25 | Calls Google Safe Browsing Lookup API v4 (requires API key) |
| Content Scan | 25 | Content script reads visible text, meta tags, and form types; flags brand mentions that don't match the root domain |

### Risk levels

| Score | Level | Badge |
|---|---|---|
| 0 – 25 | Safe | Green ✅ |
| 26 – 50 | Caution | Yellow ⚠️ |
| 51 – 75 | Suspicious | Orange 🟠 |
| 76 – 100 | Likely Phishing | Red 🚨 |

---

## Popup

Click the toolbar icon to open the popup. It has two tabs:

- **Analysis** — overall risk score, per-check breakdown with human-readable flag descriptions.
- **Dev Panel** — history of the last 10 sites checked with their scores.

---

## Developer / debug logging

Set `DEV_MODE: true` in `config.js` (it is `true` by default) to see structured, colour-coded logs in the **background service worker console**:

1. `chrome://extensions` → PhishNoMore → **Inspect views: service worker**
2. Open the **Console** tab.

Each check logs its input, flags, score, and time taken, prefixed with `[PhishNoMore]`.

---

## File structure

```
manifest.json          MV3 manifest
background.js          Service worker — coordinates checks, manages badge
content.js             Injected into pages — collects DOM signals
popup.html             Popup markup
popup.js               Popup rendering logic
config.js              API keys + thresholds (edit this)
logger.js              Structured dev logger
checks/
  urlAnalysis.js       URL heuristics (pure JS)
  sslCheck.js          SSL/TLS certificate checks
  safeBrowsing.js      Google Safe Browsing API v4
  contentScan.js       DOM brand/form analysis
icons/
  icon16.png
  icon48.png
  icon128.png
README.md
```

---

## Extending the brand list

In `checks/contentScan.js` edit the `KNOWN_BRANDS` array. Each entry is:

```js
{ name: "yourbank", domains: ["yourbank.com", "yourbank.co.uk"] }
```

Use an empty `domains: []` for generic keywords (any domain mismatch will trigger the flag).

---

## Privacy

PhishNoMore sends URLs only to Google Safe Browsing (when configured). No data is stored remotely or shared with any other service. All other analysis runs entirely in-browser.

// PhishNoMore — Structured logger
// Active when CONFIG.DEV_MODE === true.
// All output is prefixed with [PhishNoMore] and color-coded by severity.

const Logger = (() => {
  const PREFIX = "[PhishNoMore]";

  // ANSI-style CSS for browser console
  const STYLES = {
    prefix:    "color:#818cf8;font-weight:bold",
    clean:     "color:#22c55e;font-weight:bold",
    caution:   "color:#eab308;font-weight:bold",
    suspicious:"color:#f97316;font-weight:bold",
    dangerous: "color:#ef4444;font-weight:bold",
    info:      "color:#94a3b8",
    label:     "color:#e2e8f0;font-weight:bold",
    dim:       "color:#64748b"
  };

  function scoreStyle(score) {
    if (score <= 25) return STYLES.clean;
    if (score <= 50) return STYLES.caution;
    if (score <= 75) return STYLES.suspicious;
    return STYLES.dangerous;
  }

  function scoreEmoji(score) {
    if (score <= 25) return "✅";
    if (score <= 50) return "⚠️";
    if (score <= 75) return "🟠";
    return "🚨";
  }

  function isEnabled() {
    // Safe access — config.js may not be loaded in every context
    return typeof CONFIG !== "undefined" && CONFIG.DEV_MODE;
  }

  /**
   * Log the result of a single check.
   * @param {string} checkName  Human-readable check name
   * @param {string} input      URL or domain that was analysed
   * @param {{score:number, flags:string[]}} result
   * @param {number} ms         Time taken in milliseconds
   */
  function logCheck(checkName, input, result, ms) {
    if (!isEnabled()) return;

    const { score, flags } = result;
    const emoji = scoreEmoji(score);
    const sStyle = scoreStyle(score);

    console.groupCollapsed(
      `%c${PREFIX}%c 🔍 ${checkName} — took ${ms}ms  %c${emoji} ${score}/100`,
      STYLES.prefix, STYLES.label, sStyle
    );
    console.log(`%cInput:%c  ${input}`, STYLES.dim, "");
    if (flags && flags.length) {
      console.log(`%cFlags:%c  ${flags.join(", ")}`, STYLES.dim, "");
    } else {
      console.log(`%cFlags:%c  (none)`, STYLES.dim, STYLES.dim);
    }
    console.groupEnd();
  }

  /**
   * Log a general informational message.
   */
  function info(msg, ...rest) {
    if (!isEnabled()) return;
    console.log(`%c${PREFIX}%c ℹ️  ${msg}`, STYLES.prefix, STYLES.info, ...rest);
  }

  /**
   * Log a warning.
   */
  function warn(msg, ...rest) {
    if (!isEnabled()) return;
    console.warn(`%c${PREFIX}%c ⚠️  ${msg}`, STYLES.prefix, STYLES.caution, ...rest);
  }

  /**
   * Log an error (always shown, not gated by DEV_MODE).
   */
  function error(msg, ...rest) {
    console.error(`%c${PREFIX}%c ❌ ${msg}`, STYLES.prefix, STYLES.dangerous, ...rest);
  }

  /**
   * Log the final aggregated result for a page.
   */
  function logResult(url, totalScore, breakdown) {
    if (!isEnabled()) return;

    const emoji = scoreEmoji(totalScore);
    const sStyle = scoreStyle(totalScore);

    console.groupCollapsed(
      `%c${PREFIX}%c 📊 FINAL — %c${emoji} Score ${totalScore}/100%c — ${url}`,
      STYLES.prefix, STYLES.label, sStyle, STYLES.dim
    );
    for (const [name, res] of Object.entries(breakdown)) {
      const e = scoreEmoji(res.score);
      console.log(`  ${e} ${name}: ${res.score}/100  [${(res.flags || []).join(", ") || "clean"}]`);
    }
    console.groupEnd();
  }

  return { logCheck, info, warn, error, logResult };
})();

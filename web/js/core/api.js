import { t } from "./i18n.js";
// Same contract as the legacy UI: cookie session + X-QM-CSRF on every request.
// Known English server messages are shown in the UI language.
function nice(m) {
  if (/current password incorrect/i.test(m)) return t("err.pw.bad");
  if (/invalid code/i.test(m)) return t("err.code.bad");
  const h = /^HTTP (\d{3})$/.exec(m); if (h) return t("err.http").replace("{n}", h[1]);
  return m;
}
let onUnauthorized = () => {};
export const setUnauthorizedHandler = (fn) => { onUnauthorized = fn; };

// A fetch that dies at the network layer used to reach the UI as the browser's
// own wording ("Failed to fetch"), which says nothing to the person holding the
// phone. Both of those cases now arrive as a sentence they can act on, with
// error.network / error.timeout set so a caller can tell them apart from a real
// answer. Long actions run as server jobs (see core/jobs.js) so they never hit
// this timeout; the ones that stay synchronous are bounded well under it.
const TIMEOUT_MS = 60000;
const SLOW_MS = 300000;

async function req(method, path, body, timeoutMs = TIMEOUT_MS) {
  const opts = { method, headers: { "Content-Type": "application/json", "X-QM-CSRF": "1" }, credentials: "same-origin" };
  if (body !== undefined) opts.body = JSON.stringify(body);
  const ctl = typeof AbortController === "function" ? new AbortController() : null;
  let timer = 0;
  if (ctl) { opts.signal = ctl.signal; timer = setTimeout(() => ctl.abort(), timeoutMs); }
  let res;
  try {
    res = await fetch(path, opts);
  } catch (e) {
    const aborted = !!(e && e.name === "AbortError");
    const error = new Error(t(aborted ? "err.slow" : "err.net"));
    error.timeout = aborted;
    error.network = !aborted;
    throw error;
  } finally { if (timer) clearTimeout(timer); }
  if (res.status === 401 && path !== "/api/login" && !path.startsWith("/api/passkeys/login")) { onUnauthorized(); throw new Error("unauthorized"); }
  let data = null;
  try { data = await res.json(); } catch { /* empty body */ }
  if (!res.ok) {
    const msg = (data && data.detail) || `HTTP ${res.status}`;
    const error = new Error(typeof msg === "string" ? nice(msg) : JSON.stringify(msg));
    if (data && data.detail !== undefined) error.detail = data.detail;
    // Callers that need to tell a 429 (login lockout) from any other
    // failure read the status and the Retry-After wait here.
    error.status = res.status;
    const ra = res.headers.get("Retry-After");
    if (ra !== null) { const n = parseInt(ra, 10); if (Number.isFinite(n)) error.retryAfter = n; }
    throw error;
  }
  return data;
}
export const api = {
  get: (p) => req("GET", p),
  post: (p, b) => req("POST", p, b),
  patch: (p, b) => req("PATCH", p, b),
  put: (p, b) => req("PUT", p, b),
  del: (p) => req("DELETE", p),
  // For the few bounded-but-slow actions that are still one request (a disk
  // mount can wait on the network): same behaviour, a longer leash.
  slow: {
    post: (p, b) => req("POST", p, b, SLOW_MS),
    put: (p, b) => req("PUT", p, b, SLOW_MS),
    del: (p) => req("DELETE", p, undefined, SLOW_MS),
  },
};

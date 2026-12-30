import { h, icon, mount } from "./core/dom.js";
import { updateBanner } from "./components/updateNotice.js";
import { clockBanner } from "./components/clockBanner.js";
import { api, setUnauthorizedHandler } from "./core/api.js";
import { startLive } from "./core/ws.js";
import { t, setLang, getLang, num } from "./core/i18n.js";
import { applyPrefs, getPrefs, setPref, effTheme } from "./core/prefs.js";
import { startParticles } from "./core/particles.js";
import { startLiveShare } from "./core/live.js";
import { bar } from "./components/ui.js";
import { createStore } from "./core/store.js";
import { refreshDrawer, closeDrawer } from "./components/drawer.js";
import { privacyHidden, setPrivacyHidden } from "./core/i18n.js";
import { toast } from "./components/toast.js";
import { maybeWelcome } from "./components/welcome.js";
import { maybeSetupWizard, openSetupWizardFromMenu } from "./components/setupWizard.js";
import { passkeyBlocker, hasLocalPasskey, setLocalPasskey, signInWithPasskey, isCancel } from "./core/passkey.js";
import overview from "./pages/overview.js";
import people from "./pages/people.js";
import system from "./pages/system.js";
import quotaPage from "./pages/quota.js";
import networkPage from "./pages/network.js";
import internetPage from "./pages/internet.js";
import vpnPage from "./pages/vpn.js";
import securityPage from "./pages/security.js";
import insightsPage from "./pages/insights.js";
import sharePage from "./pages/share.js";
import schedulePage from "./pages/schedule.js";
import migrationPage from "./pages/migration.js";
import { captureUi, restoreUi } from "./core/uiState.js";

const ROUTES = [
  { id: "overview", icon: "overview", group: "nav.main", page: overview },
  { id: "people", icon: "people", group: "nav.main", page: people, count: true },
  { id: "quota", icon: "quota", group: "nav.main", page: quotaPage },
  { id: "schedule", icon: "clock", group: "nav.main", page: schedulePage },
  { id: "network", icon: "network", group: "nav.net", page: networkPage },
  { id: "internet", icon: "internet", group: "nav.net", page: internetPage },
  { id: "security", icon: "security", group: "nav.net", page: securityPage },
  { id: "vpn", icon: "vpn", group: "nav.net", page: vpnPage },
  { id: "insights", icon: "insights", group: "nav.tools", page: insightsPage },
  { id: "share", icon: "share", group: "nav.tools", page: sharePage },
  { id: "migration", icon: "bolt", group: "nav.tools", page: migrationPage },
  { id: "system", icon: "system", group: "nav.tools", page: system },
];
const store = createStore({ authed: null, dashboard: null, live: false, route: "overview", navOpen: false });
let stopLive = null, offTimer = null;

const routeId = () => { const id = location.hash.replace(/^#\/?/, ""); return ROUTES.some((r) => r.id === id) ? id : "overview"; };
const go = (id) => { location.hash = "#/" + id; };
const refresh = async () => { try { store.set({ dashboard: await api.get("/api/dashboard") }); } catch { /* 401 handled */ } };

let loginPw = "";   // password kept in memory between the password and the 2FA step
let loginBusy = false;   // one login request at a time, across every re-render
let loginEpoch = 0;      // a response from an older screen must never redraw a newer one
let loginLockedUntil = 0;  // ms timestamp until a 429 lockout lifts (Enter-submit guard)
let loginNotice = null;    // {ip, mac, name, at}: who signed in and replaced THIS browser's session
function renderLogin(step = "password", error = "", lockedSec = 0) {
  const epoch = ++loginEpoch;
  // A 429 from /api/login (or the passkey flow) means the sign-in is
  // locked: show the translated wait, never the raw server string.
  const isLocked = (ex) => ex.status === 429 || /too many failed logins/i.test(ex.message || "");
  const lockedSecs = (ex) => (Number.isFinite(ex.retryAfter) && ex.retryAfter > 0 ? ex.retryAfter : 60);
  const lockedMsg = (ex) => t("login.locked").replace("{s}", String(lockedSecs(ex)));
  const pw = h("input", { class: "input", type: "password", autocomplete: "current-password", "aria-label": t("login.password"), placeholder: t("login.password") });
  const code = h("input", { class: "input", inputmode: "numeric", autocomplete: "one-time-code", "aria-label": t("login.code"), placeholder: t("login.code") });
  const err = h("div", { class: "err", role: "alert", hidden: !error }, error);
  const label = step === "totp" ? t("login.verify") : t("login.submit");
  const btn = h("button", { class: "btn primary", type: "submit", disabled: lockedSec > 0 }, label);
  const busy = (on) => { btn.disabled = on; btn.textContent = on ? t("login.wait") : label; btn.setAttribute("aria-busy", String(on)); };
  // Passkey sign-in: only on a device that holds one, and only where the browser can do it.
  const pkBtn = h("button", { class: "btn", type: "button", hidden: true, onclick: async () => {
    if (loginBusy) return;
    loginBusy = true; pkBtn.disabled = true;
    try {
      await signInWithPasskey();
      if (store.get().authed) return;
      loginPw = ""; loginBusy = false;
      await boot();
    } catch (ex) {
      if (store.get().authed || epoch !== loginEpoch || isCancel(ex)) return;
      if (isLocked(ex)) {
        const s = lockedSecs(ex);
        loginLockedUntil = Date.now() + s * 1000;
        err.hidden = false; err.textContent = lockedMsg(ex);
        btn.disabled = true;
        setTimeout(() => { if (epoch === loginEpoch) { btn.disabled = false; err.hidden = true; } }, s * 1000);
        return;
      }
      const bad = /invalid credentials|unauthorized|401/i.test(ex.message);
      if (bad) setLocalPasskey(false);
      err.hidden = false; err.textContent = bad ? t("pk.login.fail") : ex.message;
    } finally { loginBusy = false; pkBtn.disabled = false; }
  } }, icon("shield", 15), t("pk.login"));
  if (step !== "totp" && hasLocalPasskey()) passkeyBlocker().then((b) => { if (b === null && epoch === loginEpoch) pkBtn.hidden = false; }).catch(() => {});
  // Another device signed in with the admin password and took over: say who (IP, MAC, name, time).
  const notice = loginNotice ? h("div", { class: "login-notice", role: "alert" },
    h("b", {}, t("login.replaced")),
    ...[["ip", loginNotice.ip], ["mac", loginNotice.mac], ["name", loginNotice.name]].map(([k, v]) =>
      h("div", { class: "ln-row" }, h("span", {}, t("login.replaced." + k)), h("code", {}, v || t("login.replaced.unknown")))),
    loginNotice.at ? h("div", { class: "ln-row" }, h("span", {}, t("login.replaced.at")), h("code", {}, new Date(loginNotice.at * 1000).toLocaleString())) : null,
    h("p", {}, t("login.replaced.hint"))) : null;
  const form = h("form", { class: "login-card", onsubmit: async (e) => {
    e.preventDefault();
    if (loginBusy || Date.now() < loginLockedUntil) return;
    loginBusy = true; busy(true);
    try {
      if (step !== "totp") loginPw = pw.value;
      const res = await api.post("/api/login", { password: loginPw, code: step === "totp" ? (code.value.trim() || undefined) : undefined });
      if (store.get().authed) return;
      if (res && res.ok === false && res.totp) { renderLogin("totp"); return; }
      loginPw = "";
      loginBusy = false;
      await boot();
    } catch (ex) {
      if (store.get().authed || epoch !== loginEpoch) return;
      if (step !== "totp") loginPw = "";
      if (isLocked(ex)) { renderLogin(step, lockedMsg(ex), lockedSecs(ex)); return; }
      renderLogin(step, /invalid credentials|unauthorized|401|password/i.test(ex.message) ? t(step === "totp" ? "login.wrongcode" : "login.wrong") : ex.message);
    } finally { loginBusy = false; if (epoch === loginEpoch) busy(false); }
  } },
    h("img", { class: "logo-lg", src: "logo.svg", alt: "" }),
    h("div", {}, h("h1", {}, t("login.title")), h("p", {}, t("login.sub"))),
    notice,
    step === "totp" ? code : pw, err,
    btn, pkBtn);
  mount(document.getElementById("root"), h("div", { class: "login" }, form));
  (step === "totp" ? code : pw).focus();
  if (lockedSec > 0) {
    // Submit stays disabled for the lockout; redraw a fresh sign-in
    // form once the wait is over (only if this screen is still current).
    loginLockedUntil = Date.now() + lockedSec * 1000;
    setTimeout(() => { if (epoch === loginEpoch) renderLogin(step); }, lockedSec * 1000);
  }
}

function sidebar(s) {
  const groups = [];
  for (const r of ROUTES) { let g = groups.find((x) => x.k === r.group); if (!g) groups.push(g = { k: r.group, items: [] }); g.items.push(r); }
  const b = s.dashboard?.bundle, pct = b && b.total_gb > 0 ? Math.round((b.used_gb / b.total_gb) * 100) : 0;
  const rail = getPrefs().rail;
  const adminName = (s.dashboard?.admin_name || "").trim() || t("side.admin"), initial = (Array.from(adminName)[0] || "A").toUpperCase();
  return h("aside", { class: "side" },
    h("div", { class: "brand" }, h("img", { class: "logo", src: "logo.svg", alt: "" }), h("div", { class: "wm" }, "Net", h("b", {}, "rex")),
      h("button", { type: "button", class: "collapse-btn", "aria-label": rail ? t("common.expand") : t("common.collapse"), title: rail ? t("common.expand") : t("common.collapse"),
        onclick: () => { setPref("rail", !rail); renderShell(); } }, icon("panel", 18))),
    h("nav", { class: "nav", "aria-label": "Main" }, groups.map((g) => h("div", { class: "nav-group" }, h("div", { class: "nav-glabel" }, t(g.k)),
      g.items.map((r) => h("a", { class: "nav-i" + (s.route === r.id ? " on" : ""), href: "#/" + r.id, title: t("nav." + r.id), "aria-current": s.route === r.id ? "page" : null, onclick: () => store.set({ navOpen: false }) },
        icon(r.icon), h("span", { class: "nav-t" }, t("nav." + r.id)),
        r.count && s.dashboard ? h("span", { class: "nav-badge" }, num(s.dashboard.counts?.persons ?? s.dashboard.users.filter((u) => !u.protected).length, 0)) : null))))),
    b ? h("div", { class: "side-meter" }, h("div", { class: "sm-top" }, h("span", {}, t("side.bundle")), h("b", {}, num(pct, 0) + "%")),
      bar(pct), h("div", { class: "sm-sub" }, `${num(Math.max(0, b.remaining_gb))} ${t("common.gb")} ${t("side.left")}`)) : null,
    h("div", { class: "side-foot" }, h("span", { class: "av", style: { background: "linear-gradient(135deg,var(--accent),var(--accent-2))", color: "var(--accent-ink)" } }, initial),
      h("div", { class: "who" }, h("b", { title: adminName }, adminName), h("span", {}, h("i", { class: "dot " + (s.live ? "ok" : "") }), s.live ? t("common.live") : t("common.offline"))),
      h("button", { type: "button", class: "icon-btn", "aria-label": t("common.logout"), title: t("common.logout"), onclick: logout }, icon("logout", 16))));
}

async function logout() { stopBrowserTime(); try { await api.post("/api/logout"); } catch { /* ignore */ } if (stopLive) stopLive(); stopLive = null; store.set({ authed: false, dashboard: null, live: false }); }

let lastRoute = null, lastDrawn = null, fullDraw = false;   // fullDraw: language/theme switch, nothing to carry over
function renderShell() {
  const s = store.get();
  const route = ROUTES.find((r) => r.id === s.route);
  const ctx = { dashboard: s.dashboard, live: s.live, getDashboard: () => store.get().dashboard, refresh, rerender, touch: () => store.set({}) };
  const page = route.page(ctx, { icon: route.icon });
  if (lastRoute !== s.route) { page.classList.add("enter"); lastRoute = s.route; }
  const dark = effTheme() === "dark", lang = getLang();
  const du = s.dashboard;
  const sub = route.id === "people" ? (du?.counts ? `${num(du.counts.persons, 0)} ${t("pp.users")} · ${num(du.counts.devices, 0)} ${t("pp.devs")}` : du ? `${num(du.users.filter((u) => !u.protected).length, 0)} ${t("sub.people")}` : "") : t(({ overview: "sub.overview", system: "sub.system", vpn: "sub.vpn", quota: "sub.quota", network: "sub.network", internet: "sub.internet", security: "sub.security", insights: "sub.insights", share: "sub.share", migration: "sub.migration" })[route.id] || "");
  const setLangTo = (l) => { setPref("lang", l); rerender(true); };
  const root = document.getElementById("root");
  const keep = root.firstChild && lastDrawn === s.route && !fullDraw ? captureUi(root) : null, oldSide = root.querySelector(".side");
  lastDrawn = s.route; fullDraw = false;
  const shell = h("div", { class: "shell" + (s.navOpen ? " nav-open" : "") + (getPrefs().rail ? " rail" : "") },
    sidebar(s), h("div", { class: "nav-scrim", onclick: () => store.set({ navOpen: false }) }),
    h("main", { class: "main", id: "content" },
      h("header", { class: "top" },
        h("div", { class: "top-l" }, h("button", { type: "button", class: "icon-btn menu-btn", "aria-label": t("common.menu"), onclick: () => store.set({ navOpen: !s.navOpen }) }, icon("menu")),
          h("div", {}, h("h1", {}, t("nav." + route.id)), h("p", {}, sub))),
        h("div", { class: "top-actions" },
          h("button", { type: "button", class: "icon-btn", "aria-label": t("wiz.open"), title: t("wiz.open"), onclick: () => openSetupWizardFromMenu(refresh) }, icon("bolt")),
          h("div", { class: "seg", role: "group", "aria-label": t("common.language") },
            h("button", { type: "button", class: lang === "ar" ? "on" : "", "aria-pressed": String(lang === "ar"), onclick: () => setLangTo("ar") }, "ع"),
            h("button", { type: "button", class: lang === "en" ? "on" : "", "aria-pressed": String(lang === "en"), onclick: () => setLangTo("en") }, "EN")),
          h("button", { type: "button", class: "icon-btn", "aria-label": t(privacyHidden() ? "common.priv.show" : "common.priv.hide"), title: t(privacyHidden() ? "common.priv.show" : "common.priv.hide"), "aria-pressed": String(!privacyHidden()), onclick: () => { setPrivacyHidden(!privacyHidden()); rerender(); } }, icon(privacyHidden() ? "eyeoff" : "eye")),
          h("button", { type: "button", class: "icon-btn", "aria-label": t("common.theme"), title: t("common.theme"), onclick: () => { setPref("theme", dark ? "light" : "dark"); rerender(true); } }, icon(dark ? "sun" : "moon")))),
      updateBanner(ctx), clockBanner(ctx), page));
  // The sidebar is the same on almost every redraw (live snapshots arrive every few seconds): keep the node that
  // is already on screen, so its scrollbar and scroll position do not flicker / jump back to the top.
  const newSide = shell.querySelector(".side");
  if (oldSide && newSide && oldSide.outerHTML === newSide.outerHTML) newSide.replaceWith(oldSide);
  mount(root, shell);
  restoreUi(root, keep);
}
function rerender(full) { if (full) { fullDraw = true; setLang(getPrefs().lang); document.title = "Netrex"; } if (store.get().authed) renderShell(); else renderLogin(); }

let hiddenDirty = false;
document.addEventListener("visibilitychange", () => { if (!document.hidden && hiddenDirty && store.get().authed) { hiddenDirty = false; drawChanged(null, store.get()); } });
function drawChanged(prev, s) {
  // A background tab never repaints; it draws once when it comes back.
  if (document.hidden && document.querySelector(".shell")) { hiddenDirty = true; return; }
  // A live snapshot only needs the page + drawer refreshed; keep scroll and focus untouched.
  const sc = window.scrollY;
  const active = document.activeElement;
  const typing = active && /^(INPUT|SELECT|TEXTAREA)$/.test(active.tagName);
  // never rebuild under someone's cursor - but the very first draw after signing in must happen
  // even when a first-run dialog already holds focus, otherwise the login card stays underneath.
  if (typing && document.querySelector(".shell")) { refreshDrawer(); return; }
  renderShell();
  window.scrollTo(0, sc);
  refreshDrawer();
}

let loginShown = false;
store.subscribe((s) => {
  // Draw the login page only when we ENTER the signed-out state. Any later
  // store.set (live-status timers, a late 401) must not rebuild it: that threw
  // the user back from the 2FA step to the password step while typing.
  if (s.authed === false) { if (!loginShown) { loginShown = true; renderLogin(); } return; }
  loginShown = false;
  if (s.authed) drawChanged(null, s);
});

// Send this browser's epoch (never wall time, so timezones do not enter
// the comparison) as a clock-skew reference: once per sign-in, then hourly
// while the dashboard stays open. The server only uses it while no fresh
// NTP/HTTP verdict exists, so a wrong browser clock cannot blame a healthy
// gateway; it exists for the WAN-down case, where it is the only reference.
let clockTimer = null;
function reportBrowserTime() {
  api.post("/api/clock/client-time", { client_ts: Date.now() / 1000 })
    .then(() => refresh()).catch(() => { /* skew check is best-effort */ });
  if (!clockTimer) clockTimer = setInterval(reportBrowserTime, 3600 * 1000);
}
function stopBrowserTime() { if (clockTimer) { clearInterval(clockTimer); clockTimer = null; } }

// -- first run: what is this box for? ----------------------------------------
// A box nobody has set up yet must not touch the network, so the panel asks
// before anything else: the admin's own password (no default to guess, no
// terminal) and whether this machine serves the network or takes it over from
// the box that already does. Nothing is applied until this is answered.
async function renderFirstRun() {
  let st = { needed: false, peers: [] };
  try { st = await api.get("/api/setup/first-run"); } catch { return false; }
  if (!st.needed) return false;
  const serving = (st.peers || []).find((p) => p.serving);
  const pw = h("input", { class: "input", type: "password", autocomplete: "new-password", placeholder: t("setup.pw"), "aria-label": t("setup.pw") });
  const pw2 = h("input", { class: "input", type: "password", autocomplete: "new-password", placeholder: t("setup.pw2"), "aria-label": t("setup.pw2") });
  const err = h("p", { class: "login-err", role: "alert" });
  let choice = "";
  const choiceBtn = (id, label, note, badge) => {
    const el = h("button", { type: "button", class: "fr-choice" },
      h("b", {}, label), h("span", {}, note), badge ? h("i", {}, badge) : null);
    el.addEventListener("click", () => {
      choice = id;
      for (const c of document.querySelectorAll(".fr-choice")) c.classList.toggle("on", c === el);
    });
    return el;
  };
  const goBtn = h("button", { class: "btn primary", type: "submit" }, t("setup.submit"));
  const form = h("form", { class: "login-form" },
    h("img", { class: "logo-lg", src: "logo.svg", alt: "" }),
    h("div", {}, h("h1", {}, t("setup.title")), h("p", {}, t("setup.sub"))),
    pw, pw2,
    choiceBtn("serve", t("setup.serve"), t("setup.serve.note")),
    choiceBtn("takeover", t("setup.takeover"), t("setup.takeover.note"),
      serving ? t("setup.peer").replace("{h}", serving.hostname || serving.addr) : ""),
    h("p", { class: "muted" }, t("setup.quiet")),
    err, goBtn);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.textContent = "";
    if (!choice) { err.textContent = t("setup.fail"); return; }
    if ((pw.value || "").length < 8) { err.textContent = t("setup.short"); return; }
    if (pw.value !== pw2.value) { err.textContent = t("setup.mismatch"); return; }
    goBtn.disabled = true; goBtn.textContent = t("setup.wait");
    try {
      await api.post("/api/setup/first-run", { password: pw.value, role: choice });
      location.reload();
    } catch (ex) {
      goBtn.disabled = false; goBtn.textContent = t("setup.submit");
      err.textContent = ex.message || t("setup.fail");
    }
  });
  mount(document.getElementById("root"), h("div", { class: "login" }, form));
  pw.focus();
  return true;
}

async function boot() {
  try { if (await renderFirstRun()) return; } catch { /* fall through to sign-in */ }
  let me = { authenticated: false };
  try { me = await api.get("/api/me"); } catch { /* server unreachable */ }
  if (!me.authenticated) { loginNotice = me.replaced_by || null; store.set({ authed: false }); return; }
  loginNotice = null;
  store.set({ authed: true, route: routeId() });
  reportBrowserTime();
  await refresh();
  maybeWelcome(refresh);
  maybeSetupWizard(refresh);
  startLiveShare();
  // Identical snapshots (nothing changed in the last 5 s) are dropped instead of rebuilding the page.
  let lastSnap = "";
  if (!stopLive) stopLive = startLive((snap) => { let j = ""; try { j = JSON.stringify(snap); } catch { /* draw anyway */ } if (j && j === lastSnap) return; lastSnap = j; store.set({ dashboard: snap }); }, (live) => { clearTimeout(offTimer); if (live) store.set({ live: true }); else offTimer = setTimeout(() => store.set({ live: false }), 2500); });
}

setUnauthorizedHandler(() => {
  stopBrowserTime();
  if (stopLive) stopLive(); stopLive = null; closeDrawer();
  // Ask the server whether this session was replaced (and by whom) before the sign-in screen draws.
  api.get("/api/me").then((me) => { loginNotice = (me && me.replaced_by) || null; }).catch(() => {})
    .finally(() => store.set({ authed: false, dashboard: null, live: false }));
});
window.addEventListener("hashchange", () => { if (store.get().authed) { closeDrawer(); store.set({ route: routeId(), navOpen: false }); } });

// A chosen <select> keeps focus, which would pause live refresh; release it once a value is picked.
document.addEventListener("change", (e) => { if (e.target && e.target.tagName === "SELECT") setTimeout(() => e.target.blur(), 0); });
applyPrefs(); setLang(getPrefs().lang); startParticles();
boot();

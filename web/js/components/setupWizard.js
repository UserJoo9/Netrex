import { h, icon } from "../core/dom.js";
import { t, iso } from "../core/i18n.js";
import { api } from "../core/api.js";
import { toast } from "./toast.js";

// Guided setup: install → working system, one step at a time.
//
// Every step is backed by a check the box actually runs (cable link, a real
// DHCP probe, the dnsmasq binding, a lease from a client), so "Next" only
// unlocks when the step is genuinely done. A user who stops halfway reopens
// it where they left off, from the compass button in the header.
const STEPS = ["cable", "router-dhcp", "serving", "first-device", "done"];
const POLL_MS = 3000;

let node = null, keyHandler = null, timer = null, wiz = null;

const fill = (text, vars) => String(text || "").replace(/\{(\w+)\}/g,
  (m, k) => (vars && vars[k] !== undefined ? String(vars[k]) : m));

function close(save) {
  if (timer) { clearInterval(timer); timer = null; }
  if (keyHandler) { document.removeEventListener("keydown", keyHandler); keyHandler = null; }
  if (node) { node.remove(); node = null; }
  wiz = null;
  if (save === "dismissed") api.post("/api/wizard/state", { dismissed: true }).catch(() => {});
}

async function saveStep(step, extra) {
  try { await api.post("/api/wizard/state", { step, ...(extra || {}) }); } catch { /* resume is best-effort */ }
}

// -- what each step needs before it can be passed ----------------------------

function verdict(step) {
  const c = (wiz && wiz.checks) || {};
  const cable = c.cable || { ok: false, code: "no-card" };
  const address = c.address || { ok: false, code: "waiting" };
  const serving = c.serving || { ok: false, code: "unknown" };
  const device = c.first_device || { ok: false, code: "no-lease" };
  if (step === 0) {
    const key = "wiz.cable." + (cable.code || "no-link");
    return { ok: !!cable.ok, tone: cable.ok ? "ok" : "warn",
      text: fill(t(key in MESSAGES ? key : "wiz.cable.no-link"),
        { iface: iso(c.iface || ""), speed: iso((cable.data || {}).speed_mbps || "") }) };
  }
  if (step === 1) {
    const p = wiz.probe;
    if (!p) return { ok: false, tone: "", text: t("wiz.probe.idle") };
    if (p.ok) return { ok: true, tone: "ok", text: t("wiz.probe.we") };
    if (p.code === "router-still-serving") {
      const who = ((p.data || {}).foreign || []).join(", ");
      return { ok: false, tone: "warn", text: fill(t("wiz.probe.foreign"), { servers: iso(who || "?") }) };
    }
    if (p.degraded || p.code === "probe-unavailable" || p.code === "probe-unreliable")
      return { ok: false, tone: "warn", text: t("wiz.probe.unavailable"), degraded: true };
    if (p.code === "no-card") return { ok: false, tone: "warn", text: t("wiz.cable.no-card") };
    // Nothing answered, but Netrex is serving and the binding is healthy:
    // our own offer was probably filtered. Do not strand the user here.
    if (p.code === "nobody-serving" && c.serving && c.serving.ok)
      return { ok: true, tone: "ok", text: t("wiz.probe.none.butserving") };
    return { ok: false, tone: "warn", text: t("wiz.probe.none") };
  }
  if (step === 2) {
    const ok = !!cable.ok && !!address.ok && !!serving.ok;
    if (!cable.ok) return { ok: false, tone: "warn", text: t("wiz.cable.no-link") };
    if (!address.ok) return { ok: false, tone: "warn",
      text: fill(t("wiz.addr.missing"), { ip: iso((c || {}).gateway_ip || ""), iface: iso(c.iface || "") }) };
    const key = "wiz.serving." + (serving.code || "unknown");
    return { ok, tone: ok ? "ok" : "warn",
      text: fill(key in MESSAGES ? t(key) : t("wiz.serving.unknown"), { iface: iso(c.iface || "") }),
      canRepair: !ok };
  }
  if (step === 3) {
    if (device.ok) {
      const d = device.data || {};
      return { ok: true, tone: "ok",
        text: fill(t("wiz.dev.ok"), { name: d.name || d.mac || "", ip: iso(d.ip || "") }) };
    }
    return { ok: false, tone: "", text: fill(t("wiz.dev.wait"), { n: (c.lease_count || 0) }) };
  }
  return { ok: true, tone: "ok", text: t("wiz.done.body") };
}

// Keys that exist in the dictionary (so a new server code degrades to a
// sensible sentence instead of showing a raw key).
const MESSAGES = {
  "wiz.cable.link-up": 1, "wiz.cable.link-slow": 1, "wiz.cable.no-link": 1,
  "wiz.cable.link-down": 1, "wiz.cable.no-card": 1,
  "wiz.serving.serving": 1, "wiz.serving.dhcp-down": 1,
  "wiz.serving.dhcp-socket-missing": 1, "wiz.serving.dhcp-mismatch": 1,
  "wiz.serving.dhcp-unverified": 1, "wiz.serving.unknown": 1,
};

// -- the dialog --------------------------------------------------------------

function render() {
  if (!node) return;
  const step = wiz.step;
  const v = verdict(step);
  const c = wiz.checks || {};
  const body = node.querySelector(".wiz-body");
  const foot = node.querySelector(".wiz-foot");
  const dots = node.querySelector(".wiz-dots");

  dots.replaceChildren(...STEPS.map((id, i) => h("span", {
    class: "wiz-dot" + (i === step ? " on" : i < step ? " done" : ""),
    title: t("wiz.step." + id),
  }, i < step ? icon("check", 12) : String(i + 1))));

  const parts = [];
  parts.push(h("div", { class: "wiz-head" },
    h("b", {}, t("wiz.step." + STEPS[step])),
    h("span", { class: "sub" }, t("wiz.step." + STEPS[step] + ".sub"))));
  parts.push(h("p", { class: "wiz-say" },
    fill(t("wiz.step." + STEPS[step] + ".say"), { iface: iso(c.iface || "") })));

  if (step === 1) {
    const btn = h("button", {
      class: "btn" + (wiz.busy ? " is-busy" : ""), type: "button", disabled: !!wiz.busy,
      onclick: () => runProbe(),
    }, wiz.busy ? t("wiz.probe.running") : t("wiz.probe.run"));
    parts.push(h("div", { class: "wiz-actions" }, btn));
  }
  if (step === 2 && v.canRepair) {
    parts.push(h("div", { class: "wiz-actions" },
      h("button", { class: "btn", type: "button", onclick: () => repair() }, t("wiz.serving.repair"))));
  }
  if (step === 3) {
    parts.push(h("div", { class: "wiz-hint" }, t("wiz.dev.hint")));
  }
  parts.push(h("div", { class: "wiz-status " + (v.tone || "") },
    h("span", { class: "chip " + (v.tone || "") }, v.ok ? t("wiz.pass") : t("wiz.wait")),
    h("span", {}, v.text)));
  if (step === 4) {
    parts.push(h("div", { class: "wiz-next" },
      h("a", { class: "btn", href: "#/people", onclick: () => close() }, t("wiz.done.people")),
      h("a", { class: "btn ghost", href: "#/network", onclick: () => close() }, t("wiz.done.network"))));
  }
  body.replaceChildren(...parts);

  const last = step === STEPS.length - 1;
  const canNext = last || v.ok || v.degraded;
  foot.replaceChildren(
    h("button", { class: "btn ghost", type: "button", onclick: () => close("dismissed") }, t("wiz.later")),
    h("button", {
      class: "btn primary", type: "button", disabled: !canNext,
      onclick: () => next(v),
    }, last ? t("wiz.finish") : t("wiz.next")));
}

function next(v) {
  const step = wiz.step;
  if (step >= STEPS.length - 1) {
    const refresh = wiz.refresh;
    saveStep(STEPS.length - 1, { completed: true });
    close();
    if (refresh) refresh().catch(() => {});
    toast(t("wiz.finished"));
    return;
  }
  wiz.step = step + 1;
  if (step === 0) wiz.probe = null;
  saveStep(wiz.step);
  render();
}

async function runProbe() {
  wiz.busy = true; render();
  try {
    const r = await api.post("/api/wizard/probe");
    wiz.probe = r.probe;
    if (r.checks) wiz.checks = r.checks;
  } catch (e) {
    wiz.probe = { ok: false, code: "probe-unavailable", data: {} };
    toast(e.message || t("wiz.probe.unavailable"), "bad");
  } finally {
    wiz.busy = false;
    if (wiz) render();
  }
}

async function repair() {
  try {
    await api.post("/api/wan/repair-lan");
    toast(t("wiz.serving.repairing"));
  } catch (e) {
    toast(e.message || t("dr.failed"), "bad");
  }
  setTimeout(() => poll(true), 2500);
}

async function poll(force) {
  if (!wiz) return;
  try {
    const data = await api.get("/api/wizard");
    if (!wiz) return;
    const before = wiz.checks || {};
    wiz.checks = data.checks || {};
    if (wiz.step < STEPS.length - 1) {
      const v = verdict(wiz.step);
      const wasOk = verdictFor(before, wiz.step).ok;
      // Auto-advance the moment a check flips to green — that is the
      // "it worked" beat. Step 2 (the probe) is always the user's button.
      // The probe step is the user's own button, and the first-device step
      // keeps the success line up so they actually see the device land.
      if (v.ok && !wasOk && wiz.step !== 1 && wiz.step !== 3) {
        wiz.step += 1;
        saveStep(wiz.step);
      }
      if (wiz.step === 3 && v.ok && wiz.refresh) wiz.refresh().catch(() => {});
    }
    render();
  } catch { /* a poll miss is not an error the user must see */ }
}

function verdictFor(checks, step) {
  const saved = wiz.checks;
  wiz.checks = checks || {};
  const v = verdict(step);
  wiz.checks = saved;
  return v;
}

export function openSetupWizard(opts = {}) {
  close();
  wiz = { checks: {}, probe: null, busy: false, step: 0, refresh: opts.refresh || null };
  const state = (opts.data || {}).state || {};
  wiz.checks = (opts.data || {}).checks || {};
  wiz.step = Math.max(0, Math.min(STEPS.length - 1, Number(state.step || 0)));
  if (state.completed) wiz.step = 0;

  const dots = h("div", { class: "wiz-dots" });
  const body = h("div", { class: "wiz-body" });
  const foot = h("div", { class: "dialog-actions wiz-foot" });
  node = h("div", {},
    h("div", { class: "scrim", onclick: () => close("dismissed") }),
    h("div", { class: "dialog wide", role: "dialog", "aria-modal": "true", "aria-label": t("wiz.title") },
      h("header", {},
        h("div", { style: { flex: "1" } },
          h("div", { class: "name" }, t("wiz.title")),
          h("div", { class: "sub" }, t("wiz.sub"))),
        h("button", { class: "icon-btn", type: "button", "aria-label": t("common.close"), onclick: () => close("dismissed") }, icon("close"))),
      h("div", { class: "dialog-body" }, dots, body, foot)));
  document.body.append(node);
  keyHandler = (e) => { if (e.key === "Escape") close("dismissed"); };
  document.addEventListener("keydown", keyHandler);
  render();
  timer = setInterval(() => poll(false), POLL_MS);
  poll(true);
}

// Auto-open on a box that has never finished the walk-through.
export async function maybeSetupWizard(refresh) {
  if (node) return;
  let data;
  try { data = await api.get("/api/wizard"); } catch { return; }
  const st = (data && data.state) || {};
  if (st.completed || st.dismissed_at) return;
  openSetupWizard({ data, refresh });
}

// The header button: always available, resumes at the stored step.
export async function openSetupWizardFromMenu(refresh) {
  let data;
  try { data = await api.get("/api/wizard"); } catch { return; }
  openSetupWizard({ data, refresh });
}

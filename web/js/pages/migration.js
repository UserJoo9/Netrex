import { h, icon } from "../core/dom.js";
import { t, num } from "../core/i18n.js";
import { api } from "../core/api.js";
import { chip } from "../components/ui.js";
import { toast } from "../components/toast.js";

// Server migration: discovery, pairing code, approval, take-over.
// Polled every 1.5 s while the page is open (the state changes on the OTHER box too).
const mg = { data: null, err: "", timer: null, busy: false, code: "", addr: "", at: 0 };
const mine = () => location.hash === "#/migration";
const NEW_RUNNING = ["connecting", "transferring", "installing", "restarting", "health_check"];

async function load(ctx) {
  try { mg.data = await api.get("/api/migration"); mg.err = ""; mg.at = Date.now(); }
  catch (e) { mg.err = e.message; }
  finally { if (mine()) ctx.touch(); }
}
function poll(ctx) {
  if (mg.timer) return;
  mg.timer = setInterval(() => { if (!mine()) { clearInterval(mg.timer); mg.timer = null; return; } load(ctx); }, 1500);
}
async function act(ctx, path, body) {
  if (mg.busy) return;
  mg.busy = true; ctx.touch();
  try { mg.data = await api.post(path, body || {}); }
  catch (e) { toast(e.message, "bad"); }
  finally { mg.busy = false; ctx.touch(); }
}
const dateOf = (s) => (s && /^20\d\d/.test(s) ? new Date(s).toLocaleDateString() : t("mg.unknown"));
const row = (k, v) => h("div", {}, h("span", { class: "k" }, k), h("span", { class: "v" }, v));

function thisBox(d) {
  const serving = d.role === "active";
  // A box with nothing of its own that can see another box serving is NOT
  // in service, whatever its role says: it defaulted to active because the
  // first conflict check ran before its cable was in.
  const claimable = !!(d.fresh ?? d.empty);
  const contested = claimable && (d.peers || []).some((p) => p.serving);
  return h("section", { class: "card c5" },
    h("header", { class: "card-h" }, h("div", {}, h("h3", {}, t("mg.box")), h("span", { class: "sub" }, d.hostname)),
      chip(contested ? "warn" : serving ? "ok" : "warn",
        contested ? t("mg.notinservice") : serving ? t("mg.role.active") : t("mg.role.standby"))),
    contested ? h("div", { class: "banner", role: "status" }, icon("alert", 15), " ", t("mg.fresh.banner")) : null,
    !serving && !contested ? h("div", { class: "banner", role: "status" }, icon("alert", 15), " ", t("mg.standby.note")) : null,
    d.frozen ? h("div", { class: "banner", role: "status" }, icon("lock", 15), " ", t("mg.frozen")) : null,
    h("div", { class: "kv" },
      row(t("mg.installed"), dateOf(d.installed_at)),
      row(t("mg.epoch"), String(d.epoch)),
      row(t("mg.key"), h("code", {}, d.key_fp)),
      d.last_handover && d.last_handover.peer ? row(t("mg.last"), `${d.last_handover.direction === "in" ? t("mg.last.in") : t("mg.last.out")} ${d.last_handover.peer} · ${new Date(d.last_handover.at).toLocaleString()}`) : null),
    h("p", { class: "note" }, t("mg.box.note")));
}

const TERMINAL = ["done", "failed", "cancelled", "rolled_back", "moved"];
function peersCard(ctx, d) {
  const peers = d.peers || [];
  const idle = !d.session || TERMINAL.includes(d.session.state);
  const manual = h("input", { class: "input", placeholder: t("mg.manual.ph"), value: mg.addr, oninput: (e) => { mg.addr = e.target.value; } });
  // A fresh box (no users, no devices) may receive a handoff even when its
  // role defaulted to active; the server drops it to standby as it starts.
  const canReceive = d.role !== "active" || claimable;
  return h("section", { class: "card c7" },
    h("header", { class: "card-h" }, h("div", {}, h("h3", {}, t("mg.found")), h("span", { class: "sub" }, t("mg.found.sub"))),
      h("button", { type: "button", class: "btn ghost sm", disabled: mg.busy, onclick: () => act(ctx, "/api/migration/scan") }, icon("search", 15), t("mg.scan"))),
    peers.length ? h("div", { class: "kv" }, peers.map((p) => h("div", { class: "mg-peer" },
      h("div", {}, h("b", {}, p.hostname), " ", chip(p.serving ? "ok" : "", p.serving ? t("mg.serving") : t("mg.role." + (p.role === "active" ? "active" : "standby")))),
      h("div", { class: "note" }, `${p.addr} · ${t("mg.installed")} ${dateOf(p.installed_at)} · ${num(p.users, 0)} ${t("mg.users")} · ${num(p.devices, 0)} ${t("mg.devices")} · v${p.version}`),
      h("div", { class: "note" }, t("mg.key"), " ", h("code", {}, p.key_fp)),
      canReceive && p.serving && idle
        ? h("button", { type: "button", class: "btn primary sm", disabled: mg.busy, onclick: () => act(ctx, "/api/migration/connect", { instance_id: p.instance_id }) }, icon("bolt", 15), t("mg.takefrom"))
        : null)))
      : h("div", { class: "empty" }, h("b", {}, t("mg.none")), h("span", {}, t("mg.none.sub"))),
    canReceive && idle ? h("div", { class: "mg-manual" }, manual,
      h("button", { type: "button", class: "btn sm", disabled: mg.busy, onclick: () => act(ctx, "/api/migration/connect", { addr: mg.addr.trim() }) }, t("mg.connect"))) : null);
}

function stepsList(s) {
  if (!s || !s.steps || !s.steps.length) return null;
  return h("ol", { class: "mg-steps" }, s.steps.map((x) => h("li", { class: "mg-" + x.level }, h("code", {}, x.t), " ", x.text)));
}

function sessionCard(ctx, d) {
  const s = d.session;
  if (!s) return null;
  const peer = s.peer || {};
  let body;
  if (s.side === "new") {
    if (s.state === "enter_code") {
      const inp = h("input", { class: "input mg-code-in", inputmode: "numeric", maxlength: "9", placeholder: "0000-0000", value: mg.code, oninput: (e) => { mg.code = e.target.value; },
        onkeydown: (e) => { if (e.key === "Enter") act(ctx, "/api/migration/code", { code: mg.code }); } });
      body = [h("p", {}, t("mg.code.ask").replaceAll("{host}", peer.hostname || "")), h("div", { style: { display: "flex", gap: "8px" } }, inp,
        h("button", { type: "button", class: "btn primary", disabled: mg.busy, onclick: () => act(ctx, "/api/migration/code", { code: mg.code }) }, t("mg.code.ok")))];
    } else if (s.state === "awaiting_approval") {
      body = [h("p", {}, t("mg.wait.approve").replaceAll("{host}", peer.hostname || ""))];
    } else if (s.state === "ready") {
      const sm = s.summary || {};
      body = [h("p", {}, t("mg.ready").replaceAll("{host}", peer.hostname || "")),
        h("div", { class: "kv" }, row(t("mg.users"), num(sm.users || 0, 0)), row(t("mg.devices"), num(sm.devices || 0, 0))),
        h("div", { class: "banner" }, icon("alert", 15), " ", t("mg.ready.warn").replaceAll("{host}", peer.hostname || "")),
        h("button", { type: "button", class: "btn primary", disabled: mg.busy, onclick: () => act(ctx, "/api/migration/takeover") }, icon("bolt", 15), t("mg.takeover"))];
    } else if (s.state === "done") {
      body = [h("div", { class: "empty" }, h("div", { class: "ei" }, icon("shield", 22)), h("b", {}, t("mg.done")), h("span", {}, t("mg.done.sub").replaceAll("{host}", peer.hostname || "")))];
    } else if (s.state === "failed") {
      body = [h("div", { class: "banner", role: "alert" }, icon("alert", 15), " ", s.error)];
    } else body = [h("p", {}, t("mg.working"))];
  } else {
    if (s.state === "code_shown") {
      body = [h("p", {}, t("mg.code.show").replaceAll("{host}", peer.hostname || "").replaceAll("{ip}", peer.addr || "")),
        h("div", { class: "mg-code", "aria-live": "polite" }, s.code),
        h("p", { class: "note" }, t("mg.code.fp"), " ", h("code", {}, peer.key_fp || ""))];
    } else if (s.state === "awaiting_approval") {
      body = [h("p", {}, t("mg.approve.ask").replaceAll("{host}", peer.hostname || "").replaceAll("{ip}", peer.addr || "")),
        h("div", { class: "kv" }, row(t("mg.peer.host"), peer.hostname || ""), row(t("mg.peer.ip"), peer.addr || ""), row(t("mg.key"), h("code", {}, peer.key_fp || "")), row(t("mg.installed"), dateOf(peer.installed_at))),
        h("div", { style: { display: "flex", gap: "8px", marginTop: "12px" } },
          h("button", { type: "button", class: "btn danger", disabled: mg.busy, onclick: () => act(ctx, "/api/migration/approve") }, t("mg.approve")),
          h("button", { type: "button", class: "btn ghost", disabled: mg.busy, onclick: () => act(ctx, "/api/migration/cancel") }, t("common.cancel")))];
    } else if (s.state === "moved") {
      body = [h("div", { class: "empty" }, h("div", { class: "ei" }, icon("shield", 22)), h("b", {}, t("mg.moved").replaceAll("{host}", peer.hostname || "")), h("span", {}, t("mg.moved.sub")))];
    } else if (s.state === "rolled_back") {
      body = [h("div", { class: "banner", role: "alert" }, icon("alert", 15), " ", t("mg.rolledback"))];
    } else if (s.state === "failed") {
      body = [h("div", { class: "banner", role: "alert" }, icon("alert", 15), " ", s.error)];
    } else body = [h("p", {}, t("mg.working"))];
  }
  const cancellable = ["connecting", "enter_code", "awaiting_approval", "ready", "code_shown"].includes(s.state) && !(s.side === "old" && s.state === "awaiting_approval");
  return h("section", { class: "card c12" },
    h("header", { class: "card-h" }, h("div", {}, h("h3", {}, s.side === "new" ? t("mg.s.new") : t("mg.s.old")), h("span", { class: "sub" }, `${peer.hostname || ""} ${peer.addr ? "· " + peer.addr : ""}`)),
      chip(NEW_RUNNING.includes(s.state) ? "accent" : s.state === "failed" ? "danger" : "", t("mg.st." + s.state)),
      cancellable ? h("button", { type: "button", class: "btn ghost sm", onclick: () => act(ctx, "/api/migration/cancel") }, t("common.cancel")) : null),
    ...body, stepsList(s));
}

export default function migration(ctx) {
  if (!mg.data || Date.now() - mg.at > 1400) load(ctx);
  poll(ctx);
  const d = mg.data;
  if (!d) return h("div", { class: "page" }, h("div", { class: "grid" }, h("section", { class: "card c12" }, h("p", {}, mg.err || t("mg.loading")))));
  return h("div", { class: "page" }, h("div", { class: "grid" }, sessionCard(ctx, d), thisBox(d), peersCard(ctx, d)));
}

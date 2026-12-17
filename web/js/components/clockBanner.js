// Gateway clock-skew warning, shown above every page while the box clock
// disagrees with a trusted reference by more than the threshold. Dismissing
// hides it for this browser session only; it returns next session (and
// sooner if the skew grows into a different 10-minute bucket) for as long
// as the clock stays wrong. Detection only: the fix commands are shown,
// never run.
import { h } from "../core/dom.js";
import { t } from "../core/i18n.js";
import { wallAt, skewParts } from "../core/clockTime.js";

const fill = (txt, v) => Object.entries(v).reduce((s, [k, x]) => s.split("{" + k + "}").join(x), txt);
const DISMISS_KEY = "netrex-clock-dismissed";
let dismissedMem = "";

const signature = (c) => `${c.source || ""}:${Math.round((c.skew_seconds || 0) / 600)}`;

function isDismissed(sig) {
  try { return sessionStorage.getItem(DISMISS_KEY) === sig; }
  catch { return dismissedMem === sig; }
}
function dismiss(sig) {
  dismissedMem = sig;
  try { sessionStorage.setItem(DISMISS_KEY, sig); } catch { /* in-memory only */ }
}

export function clockBanner(ctx) {
  const c = ctx.dashboard && ctx.dashboard.clock;
  if (!c || !c.warning) return null;
  const sig = signature(c);
  if (isDismissed(sig)) return null;

  const offset = c.utc_offset_min || 0;
  const box = wallAt(c.box_ts, offset);
  const ref = wallAt(c.reference_ts, offset);
  const { hours, minutes } = skewParts(c.skew_seconds);
  const amount = [hours ? `${hours} ${t("clock.h")}` : "",
    minutes || !hours ? `${minutes} ${t("clock.min")}` : ""].filter(Boolean).join(" ");
  const tz = c.timezone || c.system_timezone || "";
  const ntpKey = c.ntp_enabled === true
    ? (c.ntp_synchronized === true ? "clock.ntp.on.sync" : "clock.ntp.on.nosync")
    : c.ntp_enabled === false ? "clock.ntp.off" : "clock.ntp.unknown";
  let browserTz = "";
  try { browserTz = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch { /* unknown */ }

  const cmds = [h("div", {}, t("clock.fix")),
    h("code", { class: "clock-cmd", dir: "ltr" }, "sudo timedatectl set-ntp true")];
  if (browserTz && browserTz !== tz) {
    cmds.push(h("div", {}, fill(t("clock.fix.tz"), { tz: browserTz })),
      h("code", { class: "clock-cmd", dir: "ltr" }, `sudo timedatectl set-timezone ${browserTz}`));
  }

  return h("div", { class: "banner warn", role: "alert" },
    h("b", {}, t("clock.title") + " "),
    fill(t("clock.body"), {
      box: `${box.date} ${box.hhmm}`, ref: `${ref.date} ${ref.hhmm}`,
      tz: tz || "—", amount, dir: t(c.skew_seconds > 0 ? "clock.ahead" : "clock.behind"),
    }),
    h("div", {}, t(ntpKey)),
    c.source === "browser" ? h("div", {}, t("clock.src.browser")) : null,
    ...cmds,
    h("div", { class: "fa", style: { "margin-top": "8px" } },
      h("button", { type: "button", class: "btn sm",
        onclick: () => { dismiss(sig); ctx.touch && ctx.touch(); } },
        t("clock.dismiss"))));
}

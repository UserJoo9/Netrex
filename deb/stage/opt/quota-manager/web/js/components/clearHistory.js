// Delete a person's / device's browsing records for a chosen period.
// Two-step confirmation: the first press counts what matches (dry run) and
// shows it; only the second press deletes. Usage (GB) and quota are never touched.
import { h } from "../core/dom.js";
import { t, num } from "../core/i18n.js";
import { api } from "../core/api.js";
import { openDialog } from "./dialog.js";
import { toast } from "./toast.js";

export const HISTORY_PERIODS = ["24h", "7d", "30d", "custom", "all"];

const pad = (n) => String(n).padStart(2, "0");
const localInput = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;

// kind: "user" | "device". onDone(): called after a real delete (e.g. reload the history view).
export function openClearHistory({ kind, id, name, onDone }) {
  const path = kind === "user" ? `/api/users/${id}/history/delete` : `/api/devices/${id}/history/delete`;
  const now = new Date();
  const period = h("select", { class: "select", "aria-label": t("ch.period") },
    HISTORY_PERIODS.map((p) => h("option", { value: p, selected: p === "24h" }, t("ch.p." + p))));
  const start = h("input", { class: "input ltr", type: "datetime-local", value: localInput(new Date(now.getTime() - 86400000)), "aria-label": t("ch.from") });
  const end = h("input", { class: "input ltr", type: "datetime-local", value: localInput(now), "aria-label": t("ch.to") });
  const custom = h("div", { class: "form-row", style: { display: "none" } },
    h("div", { class: "field" }, h("label", {}, t("ch.from")), start),
    h("div", { class: "field" }, h("label", {}, t("ch.to")), end));
  const status = h("p", { class: "banner danger", role: "status", hidden: true });
  let armed = false; // true once the count is shown and the next press deletes
  const submitBtn = () => document.querySelector('.dialog .dialog-actions button[type="submit"]');
  const disarm = () => {
    armed = false; status.hidden = true;
    const b = submitBtn(); if (b) { b.textContent = t("ch.check"); b.className = "btn primary"; }
  };
  period.addEventListener("change", () => { custom.style.display = period.value === "custom" ? "" : "none"; disarm(); });
  start.addEventListener("change", disarm); end.addEventListener("change", disarm);
  const body = () => {
    const b = { period: period.value };
    if (period.value === "custom") {
      if (!start.value || !end.value) throw new Error(t("ch.custom.bad"));
      b.start = start.value; b.end = end.value;
    }
    return b;
  };
  openDialog({
    title: t("ch.title"),
    sub: name,
    submitLabel: t("ch.check"),
    content: [
      h("p", { class: "sub" }, t(kind === "user" ? "ch.intro.user" : "ch.intro.device")),
      h("div", { class: "field" }, h("label", {}, t("ch.period")), period),
      custom,
      h("p", { class: "banner info" }, t("ch.quota.note")),
      status,
    ],
    onSubmit: async () => {
      if (!armed) {
        const r = await api.post(path, { ...body(), dry_run: true });
        if (!r.matched) { status.textContent = t("ch.none"); status.className = "banner"; status.hidden = false; return false; }
        status.textContent = t("ch.confirm").replace("{n}", num(r.matched, 0));
        status.className = "banner danger"; status.hidden = false;
        armed = true;
        const b = submitBtn(); if (b) { b.textContent = t("ch.delete"); b.className = "btn danger armed"; }
        return false;
      }
      const r = await api.post(path, body());
      toast(t("ch.done").replace("{n}", num(r.deleted, 0)));
      if (onDone) await onDone();
      return true;
    },
  });
}

// Display labels shared by every page, so an unnamed person/device reads
// the same everywhere (never a raw database id like "User #43", never a
// bare MAC with no explanation). Stored names are untouched — this only
// chooses what to show until the admin assigns a name.
import { t, iso } from "./i18n.js";

const clean = (v) => String(v || "").trim();
const vendorOf = (d) => {
  const v = clean(d && d.vendor);
  return v && v.toLowerCase() !== "unknown" ? v : "";
};

// Device label: assigned name, else the hostname it announced, else
// "Unknown device · <vendor ·> <MAC>" (vendor only when known).
export function deviceLabel(d) {
  if (!d) return t("pp.unknown_device");
  const name = clean(d.name) || clean(d.hostname);
  if (name) return name;
  const vendor = vendorOf(d);
  const mac = clean(d.mac);
  return [t("pp.unknown_device"), vendor, mac ? iso(mac) : ""]
    .filter(Boolean).join(" · ");
}

// Person label: assigned name, else "Unknown person · <their device's
// hostname or MAC>" so the admin can tell which device it belongs to.
export function personLabel(u) {
  if (!u) return t("pp.unknown_person");
  const name = clean(u.name);
  if (name) return name;
  const dev = (u.devices || []).find((d) => !d.gateway) || (u.devices || [])[0];
  const hint = dev ? (clean(dev.hostname) || (clean(dev.mac) ? iso(clean(dev.mac)) : "")) : "";
  // VPN routing rows carry device MACs instead of nested devices.
  const macHint = !hint && (u.device_macs || []).length ? iso(u.device_macs[0]) : "";
  return [t("pp.unknown_person"), hint || macHint].filter(Boolean).join(" · ");
}

// Quota presentation state. An exempt person/device is never shown a
// percentage of an allowance that does not bind them — the badge replaces
// the percentage instead of sitting next to it.
export function quotaState(u) {
  if (u && (u.exempt_quota || u.bypass)) return "exempt";
  if (!u || !(Number(u.allowance_gb) > 0)) return "unlimited";
  return "metered";
}
export const showQuotaPercent = (u) => quotaState(u) === "metered";

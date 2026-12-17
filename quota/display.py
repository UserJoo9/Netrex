"""Display definitions shared by every dashboard surface.

This module is presentation only. It never feeds enforcement, quota maths,
shaping classes or schedules: it takes the already-resolved user/device
views from the dashboard payload and derives the ONE ``counts`` object (and
the shaping display list/warnings) that Overview, People, Insights, Quota
and Network all render, so the same snapshot cannot show different numbers
under the same label on different pages.

Definitions (the gateway box is a protected quota participant, not a
person or a household device, so it is separated — never silently mixed
into person/device counts, and never removed from accounting):

* ``persons`` — non-protected users (guests included).
* ``persons_online`` — persons who are not blocked and have at least one
  connected (non-gateway) device.
* ``persons_blocked`` — blocked non-guest persons (the People filter).
* ``persons_guests`` / ``persons_guest_pending`` — guest persons, and the
  subset still waiting for approval.
* ``devices`` — visible managed devices, gateway excluded (blacklisted
  records are hidden upstream and are not in this count).
* ``devices_connected`` / ``devices_blocked`` — the same device set,
  connected now / currently blocked.
* ``device_records`` / ``person_records`` — every stored row, gateway and
  blacklisted records included. Analytics surfaces that list records must
  say "records" when they show this number.
* ``gateway_persons`` / ``gateway_devices`` — the separated gateway entity.
* ``allocated_gb`` — sum of person allowances; ``gateway_reserve_gb`` — the
  protected gateway allowance, shown separately so the two still add up to
  ``allocated_total_gb`` against ``package_gb`` (``unallocated_gb`` may be
  negative when allowances over-subscribe the package).
"""

from __future__ import annotations

from typing import Any

GATEWAY_MAC = "00:00:00:00:00:00"


def is_gateway_mac(mac: Any) -> bool:
    return str(mac or "").strip().lower() == GATEWAY_MAC


def _num(value: Any) -> float:
    try:
        return float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0


def build_counts(users: list[dict[str, Any]],
                 devices: list[dict[str, Any]], *,
                 device_records: int, person_records: int,
                 package_gb: float) -> dict[str, Any]:
    """The single counts object for one dashboard snapshot.

    ``users``/``devices`` are the resolved dashboard views (devices already
    exclude blacklisted records); the ``*_records`` totals are the raw
    stored-row counts, passed in so records are never confused with the
    managed person/device counts above.
    """
    persons = [u for u in users if not u.get("protected")]
    gateway_persons = [u for u in users if u.get("protected")]
    real_devices = [d for d in devices if not d.get("gateway")
                    and not is_gateway_mac(d.get("mac"))]
    gateway_devices = [d for d in devices if d.get("gateway")
                       or is_gateway_mac(d.get("mac"))]
    connected_owners = {d.get("user_id") for d in real_devices
                        if d.get("connected")}
    allocated = round(sum(_num(u.get("allowance_gb")) for u in persons), 3)
    reserve = round(sum(_num(u.get("allowance_gb"))
                        for u in gateway_persons), 3)
    package = round(_num(package_gb), 3)
    return {
        "persons": len(persons),
        "persons_online": sum(
            1 for u in persons
            if not u.get("blocked") and u.get("id") in connected_owners),
        "persons_blocked": sum(
            1 for u in persons if u.get("blocked") and not u.get("guest")),
        "persons_guests": sum(1 for u in persons if u.get("guest")),
        "persons_guest_pending": sum(
            1 for u in persons
            if u.get("block_state") == "guest_pending"),
        "devices": len(real_devices),
        "devices_connected": sum(1 for d in real_devices
                                 if d.get("connected")),
        "devices_blocked": sum(1 for d in real_devices if d.get("blocked")),
        "device_records": int(device_records),
        "person_records": int(person_records),
        "gateway_persons": len(gateway_persons),
        "gateway_devices": len(gateway_devices),
        "allocated_gb": allocated,
        "gateway_reserve_gb": reserve,
        "allocated_total_gb": round(allocated + reserve, 3),
        "package_gb": package,
        "unallocated_gb": round(package - allocated - reserve, 3),
    }


def shaping_display(users: list[dict[str, Any]],
                    config: dict[str, Any]) -> dict[str, Any]:
    """Applied-limits list + display warnings for the Network page.

    Lists person-level AND device-level caps with their source level (the
    old list only showed device caps, so person caps looked missing).
    Warnings are advisory only: they never block saving and never change a
    stored value. The gateway entity is excluded — its traffic is not
    shaped through a client device class.
    """
    limits: list[dict[str, Any]] = []
    for u in users:
        if u.get("protected"):
            continue
        down, up = _num(u.get("limit_down_mbps")), _num(u.get("limit_up_mbps"))
        if down > 0 or up > 0:
            limits.append({
                "level": "person", "id": u.get("id"),
                "name": u.get("name") or "", "mac": "",
                "owner_name": "", "down_mbps": down, "up_mbps": up,
                "device_macs": [d.get("mac") or ""
                                for d in u.get("devices") or []
                                if not d.get("gateway")],
            })
        for d in u.get("devices") or []:
            if d.get("gateway") or is_gateway_mac(d.get("mac")):
                continue
            ddown = _num(d.get("limit_down_mbps"))
            dup = _num(d.get("limit_up_mbps"))
            if ddown > 0 or dup > 0:
                limits.append({
                    "level": "device", "id": d.get("id"),
                    "name": d.get("name") or "",
                    "hostname": d.get("hostname") or "",
                    "vendor": d.get("vendor") or "",
                    "mac": d.get("mac") or "",
                    "owner_name": u.get("name") or "",
                    "down_mbps": ddown, "up_mbps": dup,
                })

    enabled = bool(config.get("enabled"))
    total_down = _num(config.get("total_down_mbps"))
    total_up = _num(config.get("total_up_mbps"))
    warnings: list[dict[str, Any]] = []
    if limits and not enabled:
        warnings.append({"code": "shaping_off_with_limits",
                         "count": len(limits)})
    if enabled and (total_down <= 0 or total_up <= 0):
        warnings.append({
            "code": "line_total_zero",
            "directions": [name for name, total in
                           (("down", total_down), ("up", total_up))
                           if total <= 0],
        })
    for direction, total in (("down", total_down), ("up", total_up)):
        if total <= 0:
            continue
        at_or_above = [lim for lim in limits
                       if _num(lim.get(f"{direction}_mbps")) >= total]
        if at_or_above:
            warnings.append({
                "code": "limit_at_or_above_line",
                "direction": direction, "count": len(at_or_above),
                "total_mbps": total,
                "names": [lim["name"] or lim["mac"] for lim in at_or_above],
            })
        person_sum = round(sum(
            _num(lim.get(f"{direction}_mbps")) for lim in limits
            if lim["level"] == "person"), 3)
        if person_sum > total:
            warnings.append({
                "code": "person_limits_sum_above_line",
                "direction": direction, "sum_mbps": person_sum,
                "total_mbps": total,
            })
    return {"limits": limits, "warnings": warnings,
            "enabled": enabled, "total_down_mbps": total_down,
            "total_up_mbps": total_up}

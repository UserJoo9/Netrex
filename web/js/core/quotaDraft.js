// The quota form's editable values (total, reset day, period type).
//
// A live snapshot arrives every 5 s, so the form must NOT be re-seeded on every
// payload or it would overwrite what the person is typing. The one exception is
// the UNIT: switching GiB <-> GB converts every stored number, so a draft kept
// from the old unit would write a pre-conversion number on the next Save (a
// 250 GiB bundle saved as 250 GB, which is 268 GiB). The same happens when the
// unit is switched from another browser or by another admin, so the rule keys
// off the unit carried by the payload, not off the click.

export const unitOf = (bundle) => (bundle && bundle.unit) || "gib";

export function seedDraft(bundle) {
  const b = bundle || {};
  return {
    total_gb: b.base_total_gb ?? b.total_gb,
    reset_day: b.reset_day ?? 0,
    period_type: b.period_type === "end_of_month" ? "end_of_month" : "renew_day",
  };
}

// Keep the draft while the unit is unchanged; re-seed it when it is not.
export function draftForUnit(draft, draftUnit, bundle) {
  const unit = unitOf(bundle);
  if (draft && draftUnit === unit) return { draft, draftUnit };
  return { draft: seedDraft(bundle), draftUnit: unit };
}

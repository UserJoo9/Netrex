import test from "node:test";
import assert from "node:assert/strict";
import { seedDraft, draftForUnit, unitOf } from "./quotaDraft.js";

const bundle = (unit, total, extra = {}) =>
  ({ unit, total_gb: total, reset_day: 5, period_type: "renew_day", ...extra });

test("a refresh in the same unit keeps what the person typed", () => {
  const typed = { total_gb: 300, reset_day: 9, period_type: "renew_day" };
  const out = draftForUnit(typed, "gib", bundle("gib", 250));
  assert.equal(out.draft, typed, "a 5 s payload must not overwrite the form");
  assert.equal(out.draftUnit, "gib");
});

test("a unit switch re-seeds the form instead of keeping the old number", () => {
  // REGRESSION: 250 GiB switched to GB. The stored bundle is now 268.4 GB; a
  // kept draft still said 250, so the next Save wrote 250 GB (= 268 GiB) and
  // silently shrank the bundle by ~7%.
  const typed = { total_gb: 250, reset_day: 5, period_type: "renew_day" };
  const out = draftForUnit(typed, "gib", bundle("gb", 268.4));
  assert.equal(out.draft.total_gb, 268.4, "the form must show the converted total");
  assert.equal(out.draftUnit, "gb");
  assert.equal(out.draft.reset_day, 5, "unit-independent fields are preserved");
});

test("the seed prefers the base total (recharges excluded)", () => {
  assert.equal(seedDraft(bundle("gib", 400, { base_total_gb: 250 })).total_gb, 250);
  assert.equal(seedDraft(bundle("gib", 400)).total_gb, 400);
});

test("a missing draft is seeded, and a missing unit means gib", () => {
  const out = draftForUnit(null, "", { total_gb: 120 });
  assert.equal(out.draft.total_gb, 120);
  assert.equal(out.draftUnit, "gib");
  assert.equal(unitOf({}), "gib");
  assert.equal(unitOf({ unit: "gb" }), "gb");
  assert.equal(seedDraft({ total_gb: 1, period_type: "end_of_month" }).period_type,
    "end_of_month");
});

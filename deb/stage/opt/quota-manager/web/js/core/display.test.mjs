import test from "node:test";
import assert from "node:assert/strict";
import { deviceLabel, personLabel, quotaState, showQuotaPercent } from "./display.js";
import { setLang } from "./i18n.js";

// Privacy masking is on by default, so MACs render masked; labels are
// checked for shape, not for the full address.
test("unknown device label prefers name, then hostname, then vendor + MAC", () => {
  assert.equal(deviceLabel({ name: "Phone", mac: "aa:bb:cc:dd:ee:01" }), "Phone");
  assert.equal(deviceLabel({ name: "", hostname: "bob-laptop", mac: "aa:bb:cc:dd:ee:02" }), "bob-laptop");
  const withVendor = deviceLabel({ name: "", vendor: "Acme", mac: "aa:bb:cc:dd:ee:03" });
  assert.match(withVendor, /^Unknown device · Acme · /);
  const bare = deviceLabel({ name: "", vendor: "Unknown", mac: "aa:bb:cc:dd:ee:04" });
  assert.match(bare, /^Unknown device · /);
  assert.doesNotMatch(bare, /Unknown · Unknown/);
});

test("unknown person label never shows a raw database id", () => {
  assert.equal(personLabel({ name: "Ann", devices: [] }), "Ann");
  const unnamed = personLabel({ name: "", devices: [{ hostname: "bob-laptop", mac: "aa:bb:cc:dd:ee:02" }] });
  assert.equal(unnamed, "Unknown person · bob-laptop");
  const routingRow = personLabel({ name: "", device_macs: ["aa:bb:cc:dd:ee:05"] });
  assert.match(routingRow, /^Unknown person · /);
  assert.doesNotMatch(routingRow, /User #/);
});

test("exempt quota state replaces the percentage", () => {
  assert.equal(quotaState({ exempt_quota: true, allowance_gb: 100 }), "exempt");
  assert.equal(showQuotaPercent({ exempt_quota: true, allowance_gb: 100 }), false);
  assert.equal(quotaState({ bypass: true, allowance_gb: 100 }), "exempt");
  assert.equal(quotaState({ allowance_gb: 100 }), "metered");
  assert.equal(showQuotaPercent({ allowance_gb: 100 }), true);
  assert.equal(quotaState({ allowance_gb: 0 }), "unlimited");
  assert.equal(showQuotaPercent({ allowance_gb: 0 }), false);
});

test("labels localize to Arabic", () => {
  globalThis.document = { documentElement: {} };
  try {
    setLang("ar");
    assert.match(deviceLabel({ name: "", mac: "aa:bb:cc:dd:ee:06" }), /^جهاز غير معروف · /);
    assert.match(personLabel({ name: "", devices: [] }), /^شخص غير معروف$/);
  } finally {
    setLang("en");
    delete globalThis.document;
  }
});

import test from "node:test";
import assert from "node:assert/strict";
import {
  wallAt, windowShiftMin, convertWindow, fmtUtcOffset, skewParts, fmtMinutes,
} from "./clockTime.js";

// 2026-11-23 15:00 UTC was a Monday.
const MON_1500_UTC = Date.UTC(2026, 10, 23, 15, 0) / 1000;

test("wallAt renders gateway wall time, not browser time", () => {
  assert.deepEqual(wallAt(MON_1500_UTC, 0),
    { weekday: 0, minutes: 900, hhmm: "15:00", date: "2026-11-23" });
  // UTC+2 gateway: same epoch reads 17:00, still Monday
  assert.equal(wallAt(MON_1500_UTC, 120).hhmm, "17:00");
  assert.equal(wallAt(MON_1500_UTC, 120).weekday, 0);
  // UTC-5 gateway: 10:00 Monday; a late epoch crosses into Tuesday at UTC+2
  assert.equal(wallAt(MON_1500_UTC, -300).hhmm, "10:00");
  const late = wallAt(Date.UTC(2026, 10, 23, 23, 30) / 1000, 120);
  assert.equal(late.hhmm, "01:30");
  assert.equal(late.weekday, 1);
  assert.equal(late.date, "2026-11-24");
});

test("same timezone, healthy clock: no shift, no secondary line", () => {
  const shift = windowShiftMin({
    gatewayOffsetMin: 120, browserOffset: 120, skewSeconds: 3, warning: false,
  });
  assert.equal(shift, 0);
});

test("timezone difference alone shifts the displayed window", () => {
  // gateway UTC+2, browser UTC+3: 23:00 gateway = 00:00 browser next day
  const shift = windowShiftMin({
    gatewayOffsetMin: 120, browserOffset: 180, skewSeconds: 0, warning: false,
  });
  assert.equal(shift, 60);
  assert.deepEqual(convertWindow({ start: "23:00", end: "07:00" }, shift),
    { start: "00:00", end: "08:00", startDayShift: 1, endDayShift: 0 });
});

test("skewed box: 23:00-07:00 on a clock 7h behind runs 06:00-14:00 real", () => {
  const shift = windowShiftMin({
    gatewayOffsetMin: 120, browserOffset: 120,
    skewSeconds: -7 * 3600, warning: true,
  });
  assert.equal(shift, 420);
  assert.deepEqual(convertWindow({ start: "23:00", end: "07:00" }, shift),
    { start: "06:00", end: "14:00", startDayShift: 1, endDayShift: 0 });
});

test("box ahead of true time shifts the other way; 24:00 end survives", () => {
  const shift = windowShiftMin({
    gatewayOffsetMin: 0, browserOffset: 0, skewSeconds: 3600, warning: true,
  });
  assert.equal(shift, -60);
  assert.deepEqual(convertWindow({ start: "22:00", end: "24:00" }, shift),
    { start: "21:00", end: "23:00", startDayShift: 0, endDayShift: 0 });
});

test("sub-threshold skew is not a display shift", () => {
  assert.equal(windowShiftMin({
    gatewayOffsetMin: 0, browserOffset: 0, skewSeconds: 119, warning: false,
  }), 0);
  assert.equal(windowShiftMin({
    gatewayOffsetMin: 0, browserOffset: 0, skewSeconds: null, warning: false,
  }), 0);
});

test("offset and skew formatting", () => {
  assert.equal(fmtUtcOffset(120), "UTC+02:00");
  assert.equal(fmtUtcOffset(-330), "UTC-05:30");
  assert.equal(fmtUtcOffset(0), "UTC");
  assert.deepEqual(skewParts(-7 * 3600 - 5 * 60), { hours: 7, minutes: 5, totalMin: 425 });
  assert.deepEqual(skewParts(150), { hours: 0, minutes: 3, totalMin: 3 });
  assert.equal(fmtMinutes(1440), "00:00");
  assert.equal(fmtMinutes(-60), "23:00");
});

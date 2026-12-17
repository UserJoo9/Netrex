// Pure gateway-clock / timezone display math (no DOM, no i18n).
//
// Schedules are stored and executed in GATEWAY time. The browser may sit in
// another timezone, and the gateway clock itself may be skewed against true
// time. These helpers keep the three clocks apart:
//
//   gateway wall time = epoch + gateway UTC offset
//   browser wall time = epoch + browser UTC offset
//   true epoch        = gateway epoch - skew   (skew = box - reference)
//
// A window configured for gateway wall time W therefore runs at browser
// wall time W + (browserOffset - gatewayOffset) - skew. The skew term is
// what makes a 23:00-07:00 bedtime on a box running 7 hours behind show up
// as 06:00-14:00 in the browser instead of looking correct. Conversion is
// display-only: stored windows are never rewritten.

const DAY_MIN = 1440;
const mod = (n, m) => ((n % m) + m) % m;

export const fmtMinutes = (mins) => {
  const m = mod(Math.round(mins), DAY_MIN);
  return `${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
};

export const parseHHMM = (s) => {
  const [a, b] = String(s).split(":").map(Number);
  return (a || 0) * 60 + (b || 0);
};

// Wall clock of an epoch in a fixed UTC offset: {weekday (0=Mon..6=Sun),
// minutes after midnight, hhmm, date "YYYY-MM-DD"}.
export function wallAt(epochSec, offsetMin) {
  const shifted = epochSec + offsetMin * 60;
  const days = Math.floor(shifted / 86400);
  const minutes = Math.floor((shifted - days * 86400) / 60);
  const d = new Date(shifted * 1000);
  return {
    // epoch day 0 was a Thursday (= 3 with Monday first)
    weekday: mod(days + 3, 7),
    minutes,
    hhmm: fmtMinutes(minutes),
    date: `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}-${String(d.getUTCDate()).padStart(2, "0")}`,
  };
}

export const browserOffsetMin = (date = new Date()) => -date.getTimezoneOffset();

// Minutes to ADD to a gateway wall time to read it in browser wall time.
// A sub-threshold skew is measurement noise, not a display shift, so it
// only counts while the clock warning is active.
export function windowShiftMin({ gatewayOffsetMin, browserOffset, skewSeconds, warning }) {
  const skewMin = warning && Number.isFinite(skewSeconds) ? Math.round(skewSeconds / 60) : 0;
  return browserOffset - gatewayOffsetMin - skewMin;
}

// Convert one configured window {start, end} ("HH:MM", end may be "24:00")
// by a shift. Returns display strings plus the day shift of the start
// (-1/0/+1...) so the UI can say "(next day)" instead of implying the same
// weekday.
export function convertWindow(win, shiftMin) {
  const start = parseHHMM(win.start) + shiftMin;
  const end = parseHHMM(win.end) + shiftMin;
  return {
    start: fmtMinutes(start),
    end: fmtMinutes(end),
    startDayShift: Math.floor(start / DAY_MIN),
    endDayShift: Math.floor(end / DAY_MIN),
  };
}

// "UTC+02:00" / "UTC-05:30" / "UTC"
export function fmtUtcOffset(offsetMin) {
  if (!offsetMin) return "UTC";
  const sign = offsetMin < 0 ? "-" : "+";
  const abs = Math.abs(offsetMin);
  return `UTC${sign}${String(Math.floor(abs / 60)).padStart(2, "0")}:${String(abs % 60).padStart(2, "0")}`;
}

// Split a skew into whole hours + minutes for the banner text.
export function skewParts(skewSeconds) {
  const totalMin = Math.round(Math.abs(skewSeconds) / 60);
  return { hours: Math.floor(totalMin / 60), minutes: totalMin % 60, totalMin };
}

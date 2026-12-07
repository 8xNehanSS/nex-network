// Number, size, rate and time formatting.

const intFmt = new Intl.NumberFormat("en-US");
const compactFmt = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

export const fmtInt = (n: number | null | undefined) => intFmt.format(Math.round(n || 0));
export const fmtCompact = (n: number) => (n < 10000 ? fmtInt(n) : compactFmt.format(n));

export interface Scaled {
  value: string;
  unit: string;
}

function scaled(v: number, units: string[], base: number): Scaled {
  let i = 0;
  v = v || 0;
  while (Math.abs(v) >= base && i < units.length - 1) {
    v /= base;
    i++;
  }
  const digits = i === 0 ? 0 : v < 10 ? 2 : v < 100 ? 1 : 0;
  return { value: v.toFixed(digits), unit: units[i]! };
}

/** Bits per second, decimal units. */
export const bits = (bps: number) => scaled(bps, ["bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"], 1000);
export function fmtBits(bps: number) {
  const s = bits(bps);
  return `${s.value} ${s.unit}`;
}

/** Bytes, binary units with the familiar Windows labels. */
export const bytes = (n: number) => scaled(n, ["B", "KB", "MB", "GB", "TB"], 1024);
export function fmtBytes(n: number) {
  const s = bytes(n);
  return `${s.value} ${s.unit}`;
}

/** Axis-friendly bit-rate label: 0, 500 k, 2 M. */
export function axisBits(v: number) {
  if (v === 0) return "0";
  const units: [string, number][] = [["G", 1e9], ["M", 1e6], ["k", 1e3]];
  for (const [s, d] of units) if (v >= d) return `${+(v / d).toFixed(v / d < 10 ? 1 : 0)} ${s}`;
  return String(Math.round(v));
}

/** Round a maximum up to a clean axis value and return ticks. */
export function niceTicks(max: number, count = 4) {
  if (!(max > 0)) return { max: 1, ticks: [0, 1] };
  const raw = max / count;
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw)!;
  const top = Math.ceil(max / step) * step;
  const ticks: number[] = [];
  for (let t = 0; t <= top + step / 2; t += step) ticks.push(t);
  return { max: top, ticks };
}

export function fmtDuration(sec: number) {
  sec = Math.max(0, sec || 0);
  if (sec < 1) return `${Math.round(sec * 1000)} ms`;
  if (sec < 60) return `${sec.toFixed(sec < 10 ? 1 : 0)} s`;
  const m = Math.floor(sec / 60),
    s = Math.floor(sec % 60);
  if (m < 60) return `${m} min ${String(s).padStart(2, "0")} s`;
  const h = Math.floor(m / 60);
  return `${h} h ${String(m % 60).padStart(2, "0")} min`;
}

export function fmtClock(ms: number) {
  return new Date(ms).toLocaleTimeString("en-GB", { hour12: false });
}

export function fmtAgo(ms: number, now = Date.now()) {
  const s = Math.max(0, (now - ms) / 1000);
  if (s < 5) return "just now";
  if (s < 60) return `${Math.floor(s)} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(ms).toLocaleDateString();
}

/** Go RFC 3339 times can carry nanoseconds; trim to milliseconds for Date. */
export function parseTime(s: string) {
  return Date.parse(String(s).replace(/(\.\d{3})\d+/, "$1"));
}

export function debounce<A extends unknown[]>(fn: (...a: A) => void, ms: number) {
  let t: ReturnType<typeof setTimeout> | undefined;
  return (...a: A) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...a), ms);
  };
}

export const errorMessage = (e: unknown) => (e instanceof Error ? e.message : String(e));

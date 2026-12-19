// Pure helpers behind the Reports page.

import type { Counts, SummaryBucket } from "./types";

export const RESULTS = [
  { key: "allowed", label: "Allowed" },
  { key: "blocked", label: "Blocked" },
  { key: "review", label: "Held for review" },
] as const;

export const RANGES = [
  { id: "1", label: "24 hours" },
  { id: "7", label: "7 days" },
  { id: "30", label: "30 days" },
  { id: "90", label: "90 days" },
] as const;

const HOUR = 3_600_000;

export function total(counts: Counts): number {
  return counts.allowed + counts.blocked + counts.review;
}

/** The start of a range, on a whole UTC hour or day, so that no bar is a partial one except the last. */
export function rangeStart(days: number, now = Date.now()): string {
  if (days === 1) return new Date(Math.floor(now / HOUR) * HOUR - 23 * HOUR).toISOString();
  const day = 24 * HOUR;
  return new Date(Math.floor(now / day) * day - (days - 1) * day).toISOString();
}

/** Round axis steps (1, 2 or 5 times a power of ten) that cover the maximum. */
export function ticks(maximum: number, count = 4): number[] {
  const rough = Math.max(maximum, 1) / count;
  const power = 10 ** Math.floor(Math.log10(rough));
  const step = Math.max(1, ([1, 2, 5, 10].find((n) => n * power >= rough) ?? 10) * power);
  const top = Math.ceil(Math.max(maximum, 1) / step);
  return Array.from({ length: top + 1 }, (_, index) => index * step);
}

export function bucketLabel(start: string, unit: "hour" | "day", long = false): string {
  const date = new Date(start);
  const day = date.toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
  if (unit === "day") return long ? `${day} ${date.getUTCFullYear()}` : day;
  const hour = `${String(date.getUTCHours()).padStart(2, "0")}:00`;
  return long ? `${day}, ${hour} UTC` : hour;
}

export function momentLabel(value: string): string {
  return `${bucketLabel(value, "day", true)}, ${value.slice(11, 16)} UTC`;
}

export function toCsv(series: SummaryBucket[]): string {
  const rows = series.map((item) => [item.start, item.allowed, item.blocked, item.review].join(","));
  return ["start_utc,allowed,blocked,held_for_review", ...rows].join("\r\n") + "\r\n";
}

/** A share that never rounds a few refusals away to "100%" or "0%". */
export function share(part: number, whole: number): string {
  if (whole === 0) return "0%";
  const percent = (100 * part) / whole;
  if (percent > 0 && percent < 0.1) return "under 0.1%";
  if (percent > 99.9 && percent < 100) return "over 99.9%";
  return `${Number(percent.toFixed(1))}%`;
}

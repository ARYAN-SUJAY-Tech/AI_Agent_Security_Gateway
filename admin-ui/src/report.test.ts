import { describe, expect, it } from "vitest";

import { bucketLabel, momentLabel, rangeStart, share, ticks, toCsv } from "./report";

describe("report helpers", () => {
  const now = Date.parse("2026-12-19T14:35:10Z");

  it("starts ranges on whole UTC hours and days", () => {
    expect(rangeStart(1, now)).toBe("2026-12-18T15:00:00.000Z");
    expect(rangeStart(7, now)).toBe("2026-12-13T00:00:00.000Z");
  });

  it("uses round whole-number ticks that cover the maximum", () => {
    expect(ticks(0)).toEqual([0, 1]);
    expect(ticks(3)).toEqual([0, 1, 2, 3]);
    expect(ticks(187)).toEqual([0, 50, 100, 150, 200]);
    for (const maximum of [1, 9, 10, 11, 99, 1234, 98765]) expect(ticks(maximum).at(-1)).toBeGreaterThanOrEqual(maximum);
  });

  it("never rounds a few refusals away", () => {
    expect(share(1, 10000)).toBe("under 0.1%");
    expect(share(9999, 10000)).toBe("over 99.9%");
    expect(share(1000, 1000)).toBe("100%");
    expect([1868, 136, 32].map((n) => share(n, 2036))).toEqual(["91.7%", "6.7%", "1.6%"]);
    expect(share(0, 0)).toBe("0%");
  });

  it("labels buckets in UTC and writes CSV", () => {
    const start = "2026-12-19T09:00:00+00:00";
    expect(bucketLabel(start, "hour")).toBe("09:00");
    expect(bucketLabel(start, "day")).toBe("19 Dec");
    expect(momentLabel(start)).toBe("19 Dec 2026, 09:00 UTC");
    expect(toCsv([{ start, allowed: 3, blocked: 1, review: 0 }])).toBe(
      `start_utc,allowed,blocked,held_for_review\r\n${start},3,1,0\r\n`,
    );
  });
});

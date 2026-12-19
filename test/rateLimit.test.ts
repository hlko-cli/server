import { describe, expect, it } from "vitest";
import { createLimiter } from "../src/middleware/rateLimit.js";

describe("createLimiter", () => {
  it("allows up to max per window, then blocks, then resets", () => {
    let t = 1_000;
    const l = createLimiter({ windowMs: 60_000, max: 3, now: () => t });
    expect([1, 2, 3].map(() => l.check("a").allowed)).toEqual([true, true, true]);
    const blocked = l.check("a");
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSec).toBeGreaterThan(0);
    expect(l.check("b").allowed).toBe(true); // other keys are independent
    t += 60_001;
    expect(l.check("a").allowed).toBe(true);
  });

  it("sweep drops expired entries", () => {
    let t = 0;
    const l = createLimiter({ windowMs: 10, max: 1, now: () => t });
    l.check("a");
    t = 100;
    l.sweep();
    expect(l.check("a").allowed).toBe(true);
  });
});

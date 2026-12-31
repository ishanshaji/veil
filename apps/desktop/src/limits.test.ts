import { describe, expect, it } from "vitest";
import {
  CEILING,
  DEFAULTS,
  FIELDS,
  defaultPreferences,
  loaded,
  parseLimits,
  type Limits,
} from "./limits";

function text(over: Partial<Record<keyof Limits, string>> = {}) {
  const out = {} as Record<keyof Limits, string>;
  for (const f of FIELDS) out[f] = String(CEILING[f]);
  return { ...out, ...over };
}

describe("parseLimits", () => {
  it.each(["1.5", "", "  ", "abc", "1e3", "0x10", "99999999999999999999"])(
    "rejects %j as not a whole number",
    (v) => {
      expect(parseLimits(text({ maxFiles: v }))).toEqual({
        field: "maxFiles",
        message: "Enter a whole number between 1 and 10,000",
      });
    },
  );
  it("reports the first invalid field with its ceiling", () => {
    expect(
      parseLimits(text({ maxArchiveDepth: "2.5", maxFindings: "" })),
    ).toEqual({
      field: "maxFindings",
      message: "Enter a whole number between 1 and 1,000",
    });
  });
  it("passes out-of-range integers through for the Engine to check", () => {
    expect(parseLimits(text({ maxFiles: "0", maxArchiveDepth: "-2" }))).toEqual(
      { limits: { ...CEILING, maxFiles: 0, maxArchiveDepth: -2 } },
    );
    expect(parseLimits(text({ maxFiles: " 20000 " }))).toEqual({
      limits: { ...CEILING, maxFiles: 20000 },
    });
  });
});

describe("loaded", () => {
  it("treats a non-object response as defaults without a notice", () => {
    expect(loaded(0)).toEqual({
      preferences: defaultPreferences(),
      defaulted: false,
    });
  });
  it("keeps backend preferences and the defaulted flag", () => {
    const preferences = {
      version: 1,
      policy: "github",
      limits: { ...CEILING, maxFiles: 5 },
    };
    expect(loaded({ preferences, defaulted: true })).toEqual({
      preferences,
      defaulted: true,
    });
  });
  it("falls back to defaults for malformed preferences", () => {
    const r = loaded({ preferences: { policy: "nope" }, defaulted: false });
    expect(r.preferences.limits).toEqual(DEFAULTS);
    expect(r.preferences.policy).toBe("general");
  });
});

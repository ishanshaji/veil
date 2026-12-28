import { describe, expect, it } from "vitest";
import { CEILING, DEFAULTS, defaultPreferences, loaded } from "./limits";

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

import policies from "../../../resources/policies.json";

export type Limits = {
  maxFileSize: number;
  maxImagePixels: number;
  maxFiles: number;
  maxBatchSize: number;
  maxFindings: number;
  maxArchiveDepth: number;
  maxArchiveExpanded: number;
};
export type Preferences = { version: number; policy: string; limits: Limits };

// Mirrors ScanLimits::CEILING in crates/veil-core/src/limits.rs.
export const CEILING: Limits = {
  maxFileSize: 100_000_000,
  maxImagePixels: 50_000_000,
  maxFiles: 10_000,
  maxBatchSize: 1_000_000_000,
  maxFindings: 1_000,
  maxArchiveDepth: 3,
  maxArchiveExpanded: 500_000_000,
};
export const DEFAULTS: Limits = { ...CEILING };

export const LABELS: Record<keyof Limits, string> = {
  maxFileSize: "Maximum file size (bytes)",
  maxImagePixels: "Maximum image pixels",
  maxFiles: "Maximum files per scan",
  maxBatchSize: "Maximum batch size (bytes)",
  maxFindings: "Maximum findings per file",
  maxArchiveDepth: "Maximum archive depth",
  maxArchiveExpanded: "Maximum expanded archive size (bytes)",
};
export const FIELDS = Object.keys(CEILING) as (keyof Limits)[];
export const POLICIES = Object.keys(policies.profiles);

export function defaultPreferences(): Preferences {
  return { version: 1, policy: "general", limits: { ...DEFAULTS } };
}

function isPreferences(v: unknown): v is Preferences {
  if (typeof v !== "object" || v === null) return false;
  const o = v as Record<string, unknown>;
  const l = o.limits as Record<string, unknown> | null;
  return (
    typeof o.policy === "string" &&
    POLICIES.includes(o.policy) &&
    typeof l === "object" &&
    l !== null &&
    FIELDS.every((f) => typeof l[f] === "number")
  );
}

/** Accepts a backend Preferences value; anything else yields defaults. */
export function toPreferences(v: unknown): Preferences {
  if (!isPreferences(v)) return defaultPreferences();
  const limits = { ...DEFAULTS };
  for (const f of FIELDS) limits[f] = v.limits[f];
  return { version: 1, policy: v.policy, limits };
}

/** Reads a preferences_get response; a non-object response means defaults, no notice. */
export function loaded(v: unknown): {
  preferences: Preferences;
  defaulted: boolean;
} {
  if (typeof v !== "object" || v === null)
    return { preferences: defaultPreferences(), defaulted: false };
  const o = v as Record<string, unknown>;
  return {
    preferences: toPreferences(o.preferences),
    defaulted: o.defaulted === true,
  };
}

export function wholeNumberMessage(f: keyof Limits): string {
  return (
    "Enter a whole number between 1 and " + CEILING[f].toLocaleString("en-US")
  );
}

/**
 * Parses form text into limits. Returns the first field whose text is not a
 * whole number; range checks are left to the Engine.
 */
export function parseLimits(
  text: Record<keyof Limits, string>,
): { limits: Limits } | { field: keyof Limits; message: string } {
  const limits = { ...DEFAULTS };
  for (const f of FIELDS) {
    const t = text[f].trim();
    const n = Number(t);
    if (!/^[+-]?\d+$/.test(t) || !Number.isSafeInteger(n))
      return { field: f, message: wholeNumberMessage(f) };
    limits[f] = n;
  }
  return { limits };
}

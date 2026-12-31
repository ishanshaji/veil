import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { messageOf } from "./errors";
import {
  CEILING,
  DEFAULTS,
  FIELDS,
  LABELS,
  POLICIES,
  parseLimits,
  toPreferences,
  type Limits,
  type Preferences,
} from "./limits";

export function Settings({
  preferences,
  onChange,
  onClose,
}: {
  preferences: Preferences;
  onChange: (p: Preferences) => void;
  onClose: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null),
    first = useRef<HTMLSelectElement>(null);
  const [policy, setPolicy] = useState(preferences.policy),
    [limits, setLimits] = useState<Record<keyof Limits, string>>(
      text(preferences.limits),
    ),
    [error, setError] = useState(""),
    [invalid, setInvalid] = useState<keyof Limits | null>(null),
    [busy, setBusy] = useState(false);
  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal();
    first.current?.focus();
    return () => d?.close();
  }, []);
  function text(l: Limits) {
    const out = {} as Record<keyof Limits, string>;
    for (const f of FIELDS) out[f] = String(l[f]);
    return out;
  }
  async function save(e: React.FormEvent) {
    e.preventDefault();
    const parsed = parseLimits(limits);
    if ("field" in parsed) {
      // Not a whole number: the Engine would only report a type error.
      setInvalid(parsed.field);
      setError(parsed.message);
      ref.current
        ?.querySelector<HTMLInputElement>(`input[name="${parsed.field}"]`)
        ?.focus();
      return;
    }
    const next: Preferences = { version: 1, policy, limits: parsed.limits };
    setBusy(true);
    setInvalid(null);
    setError("");
    try {
      const r = await invoke<unknown>("preferences_set", {
        preferences: next,
      });
      onChange(typeof r === "object" && r !== null ? toPreferences(r) : next);
      onClose();
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  }
  async function reset() {
    setBusy(true);
    setInvalid(null);
    setError("");
    try {
      const p = toPreferences(await invoke<unknown>("preferences_reset"));
      setPolicy(p.policy);
      setLimits(text(p.limits));
      onChange(p);
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <dialog
      ref={ref}
      className="settings"
      aria-modal="true"
      aria-labelledby="settings-title"
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
    >
      {/* Whole numbers are checked here; the Engine checks ranges. */}
      <form noValidate onSubmit={save}>
        <h2 id="settings-title">Settings</h2>
        <label>
          Policy
          <select
            ref={first}
            value={policy}
            onChange={(e) => setPolicy(e.target.value)}
          >
            {POLICIES.map((k) => (
              <option key={k} value={k}>
                {k}
              </option>
            ))}
          </select>
        </label>
        {FIELDS.map((f) => (
          <label key={f}>
            {LABELS[f]}
            <input
              type="number"
              name={f}
              min={1}
              max={CEILING[f]}
              step={1}
              value={limits[f]}
              aria-invalid={invalid === f || undefined}
              aria-describedby={invalid === f ? "settings-error" : undefined}
              onChange={(e) => setLimits({ ...limits, [f]: e.target.value })}
            />
            <small>Maximum {CEILING[f].toLocaleString("en-US")}</small>
          </label>
        ))}
        {error && (
          <p id="settings-error" role="alert">
            {error}
          </p>
        )}
        <nav>
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              setLimits(text(DEFAULTS));
              setPolicy("general");
              setInvalid(null);
              setError("");
            }}
          >
            Restore defaults
          </button>
          <button type="button" disabled={busy} onClick={reset}>
            Reset preferences
          </button>
          <span />
          <button type="button" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="primary" disabled={busy}>
            Save
          </button>
        </nav>
      </form>
    </dialog>
  );
}

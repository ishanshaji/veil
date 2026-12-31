import type { Link } from "./links";
import { messageOf } from "./errors";
import { Settings } from "./Settings";
import {
  POLICIES,
  defaultPreferences,
  loaded,
  toPreferences,
  type Preferences,
} from "./limits";
import { useState, useEffect, useRef, lazy, Suspense } from "react";
import { createRoot } from "react-dom/client";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  ShieldCheck,
  FilePlus2,
  FolderOpen,
  ScanLine,
  Layers,
  Sun,
  Trash2,
  Download,
  Undo,
  Redo,
  Eye,
  LockKeyhole,
  Settings as Gear,
  RefreshCw,
} from "lucide-react";
import "@fontsource/inter/latin-400.css";
import "@fontsource/inter/latin-600.css";
import "@fontsource/jetbrains-mono/latin-400.css";
import "./style.css";
// Cytoscape is large; load the exposure map only when it is opened.
const Exposure = lazy(() =>
  import("./Map").then((m) => ({ default: m.Exposure })),
);
type Box = { x: number; y: number; w: number; h: number };
type Finding = {
  member: number | null;
  start: number;
  area: Box | null;
  category: string;
  reason: string;
  masked: string;
  confidence: string;
  severity: string;
};
type Entry = {
  metadata: string[];
  members: string[];
  editable: boolean;
  name: string;
  size: number;
  status: string;
  duplicate: number | null;
  image: boolean;
  findings: Finding[];
  outcome: { state: string; code: string; class?: string };
};
type Session = {
  links?: Link[];
  advice?: string;
  files: Entry[];
  stopped?: string;
};
type Plan = { ids: number[]; manual: Box[] };
const empty: Plan = { ids: [], manual: [] };
function App() {
  const [s, set] = useState<Session>({ files: [] }),
    [i, select] = useState(0),
    [image, show] = useState(""),
    [busy, wait] = useState(""),
    [message, say] = useState(""),
    [zoom, scale] = useState(100),
    [compare, flip] = useState(false),
    [light, theme] = useState(false),
    [query, search] = useState("");
  const [history, save] = useState([empty]),
    [pos, seek] = useState(0);
  const p = history[pos],
    file = s.files[i],
    count = p.ids.length + p.manual.length;
  const [map, view] = useState(false),
    [policy, profile] = useState("general");
  const [prefs, setPrefs] = useState<Preferences>(defaultPreferences),
    [settings, openSettings] = useState(false);
  function applyPrefs(next: Preferences) {
    setPrefs(next);
    profile(next.policy);
  }
  useEffect(() => {
    let live = true;
    invoke<unknown>("preferences_get")
      .then((r) => {
        if (!live) return;
        const { preferences, defaulted } = loaded(r);
        applyPrefs(preferences);
        if (defaulted) say("Saved settings were invalid. Defaults applied.");
      })
      .catch((e) => {
        if (live) say(messageOf(e));
      });
    return () => {
      live = false;
    };
  }, []);
  async function changePolicy(next: string) {
    const previous = policy;
    profile(next);
    const preferences = { ...prefs, policy: next };
    try {
      const r = await invoke<unknown>("preferences_set", { preferences });
      setPrefs(
        typeof r === "object" && r !== null ? toPreferences(r) : preferences,
      );
    } catch (e) {
      profile(previous);
      say(messageOf(e));
    }
  }
  const [order, sort] = useState("location");
  const priorities = ["critical", "high", "medium", "low"];
  const visible = (file?.findings ?? [])
    .map((f, n) => ({ f, n }))
    .filter(({ f }) =>
      [f.category, f.severity, f.confidence, f.reason]
        .join(" ")
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
    );
  if (order === "priority")
    visible.sort(
      (a, b) =>
        priorities.indexOf(a.f.severity) - priorities.indexOf(b.f.severity),
    );
  if (order === "category")
    visible.sort((a, b) => a.f.category.localeCompare(b.f.category));
  const allSelected = visible.every(({ n }) => p.ids.includes(n));
  function selectVisible() {
    const ids = new Set(p.ids);
    for (const { n } of visible) {
      if (allSelected) ids.delete(n);
      else ids.add(n);
    }
    edit({ ...p, ids: [...ids] });
  }
  const origin = useRef<number[]>([]);
  function edit(plan: Plan) {
    save([...history.slice(0, pos + 1), plan]);
    seek(pos + 1);
    flip(false);
  }
  function toggle(id: number) {
    edit({
      ...p,
      ids: p.ids.includes(id) ? p.ids.filter((n) => n !== id) : [...p.ids, id],
    });
  }
  function choose(n: number) {
    view(false);
    select(n);
    save([empty]);
    seek(0);
    scale(100);
    flip(false);
    search("");
    say("");
  }
  useEffect(() => {
    let live = true;
    show("");
    if (file?.image)
      invoke<string>("preview", { index: i })
        .then((v) => {
          if (live) show("data:image/png;base64," + v);
        })
        .catch((e) => {
          if (live) say(messageOf(e));
        });
    return () => {
      live = false;
    };
  }, [file, i]);
  async function scan(mode: string) {
    if (busy) return;
    wait("Scanning…");
    try {
      const next = await invoke<Session | null>("scan", { mode, policy });
      if (next) {
        set(next);
        choose(0);
        if (!next.files.length) say("No files found");
      }
    } catch (e) {
      say(messageOf(e));
    } finally {
      wait("");
    }
  }
  async function rescan() {
    if (busy) return;
    wait("Rescanning…");
    try {
      const r = await invoke<{
        session: Session;
        summary: {
          reused: number;
          reinspected: number;
          added: number;
          removed: number;
        };
      }>("rescan");
      if (!r?.session) return;
      set(r.session);
      // Plan ids refer to finding indexes, which may have changed. Keep the
      // same file selected when it is still present; indexes shift when
      // earlier files are removed or added.
      const files = r.session.files,
        name = file?.name;
      const kept =
        i < files.length && files[i].name === name
          ? i
          : files.findIndex((f) => f.name === name);
      choose(kept >= 0 ? kept : 0);
      const m = r.summary;
      say(
        "Rescanned · " +
          m.reused +
          " reused · " +
          m.reinspected +
          " re-inspected · " +
          m.added +
          " added · " +
          m.removed +
          " removed",
      );
    } catch (e) {
      say(messageOf(e));
    } finally {
      wait("");
    }
  }
  useEffect(() => {
    const events = [
      listen<number>("progress", (e) =>
        // A late event must not put the UI back into a busy state.
        wait((b) => (b ? "Scanned " + e.payload + " files" : b)),
      ),
      listen("import-drop", () => scan("drop")),
    ];
    return () => events.forEach((e) => void e.then((off) => off()));
  }, [busy, policy]);
  async function publish() {
    if (
      !confirm(
        file.image
          ? "Cover selections and remove metadata in a new PNG?"
          : "Replace selected values with [REDACTED] in a new text copy? JSON and CSV structure will be checked.",
      )
    )
      return;
    wait("Verifying…");
    try {
      const r = await invoke<{
        copy: string;
        regions: number;
        remaining: number;
      } | null>("export", { index: i, ...p });
      if (r)
        say(
          "Verified " +
            r.regions +
            " selections · " +
            r.remaining +
            " remaining findings · " +
            r.copy,
        );
    } catch (e) {
      say("Export failed · " + messageOf(e));
    } finally {
      wait("");
    }
  }
  function point(e: React.PointerEvent<HTMLImageElement>) {
    const t = e.currentTarget,
      b = t.getBoundingClientRect();
    return [
      Math.round(
        Math.min(1, Math.max(0, (e.clientX - b.left) / b.width)) *
          t.naturalWidth,
      ),
      Math.round(
        Math.min(1, Math.max(0, (e.clientY - b.top) / b.height)) *
          t.naturalHeight,
      ),
    ];
  }
  const total = s.files.reduce((n, f) => n + f.findings.length, 0);
  return (
    <div className={light ? "light" : ""}>
      <header>
        <strong>
          <ShieldCheck /> V E I L
        </strong>
        <span />
        <small>
          <LockKeyhole /> Local processing
        </small>
        <button
          aria-label="Settings"
          disabled={!!busy}
          onClick={() => openSettings(true)}
        >
          <Gear />
        </button>
        <button aria-label="Change theme" onClick={() => theme(!light)}>
          <Sun />
        </button>
      </header>
      {settings && (
        <Settings
          preferences={prefs}
          onChange={applyPrefs}
          onClose={() => openSettings(false)}
        />
      )}
      <main>
        <nav>
          <div>
            <h1>{file ? "Privacy review" : "Know what you’re sharing."}</h1>
            {s.files.length} {s.files.length === 1 ? "file" : "files"} · {total}{" "}
            {total === 1 ? "finding" : "findings"} {s.stopped}
          </div>
          <span />
          {file && (
            <select
              aria-label="Export anonymous report"
              value=""
              disabled={!!busy}
              onChange={async (e) => {
                const format = e.target.value;
                try {
                  await invoke("report", { format });
                  say("Anonymous report saved");
                } catch (error) {
                  say(messageOf(error));
                }
              }}
            >
              <option disabled value="">
                Report ▾
              </option>
              <option value="json">JSON</option>
              <option value="html">HTML</option>
              <option value="pdf">PDF</option>
            </select>
          )}
          <select
            aria-label="Next scan policy"
            title="Policy for next scan"
            value={policy}
            onChange={(e) => void changePolicy(e.target.value)}
          >
            {POLICIES.map((k) => (
              <option key={k} value={k}>
                Next · {k} ▾
              </option>
            ))}
          </select>
          {busy ? (
            <>
              <b role="status">{busy}</b>
              {busy !== "Verifying…" && (
                <button onClick={() => invoke("cancel")}>Cancel</button>
              )}
            </>
          ) : (
            <>
              {file && (
                <button
                  onClick={async () => {
                    try {
                      await invoke("clear");
                    } catch (e) {
                      say(messageOf(e));
                      return;
                    }
                    set({ files: [] });
                    choose(0);
                  }}
                >
                  <Trash2 />
                  Clear
                </button>
              )}
              {file && (
                <button onClick={rescan}>
                  <RefreshCw />
                  Rescan
                </button>
              )}
              <button onClick={() => scan("folder")}>
                <FolderOpen />
                Folder
              </button>
              <button className="primary" onClick={() => scan("files")}>
                <FilePlus2 />
                {file ? "New scan" : "Choose files"}
              </button>
            </>
          )}
        </nav>
        {message && <p role="status">{message}</p>}
        {!file ? (
          <article>
            <ScanLine size={48} />
            <h2>Drop files or a folder here</h2>Scan screenshots locally with
            English OCR.<p>PNG · JPEG · WebP · UTF-8 text · Source code</p>
          </article>
        ) : (
          <fieldset disabled={!!busy}>
            <aside>
              <h3>
                <Layers /> Files
              </h3>
              <button onClick={() => view(!map)}>
                Exposure map · {s.links?.length}
              </button>
              <small>{s.advice}</small>
              {s.files.map((f, n) => (
                <button
                  key={n}
                  className={n === i ? "active" : ""}
                  onClick={() => choose(n)}
                >
                  {n + 1}. {f.name || "Unavailable"} · {f.findings.length}
                  <small>
                    {f.status}{" "}
                    {f.duplicate !== null
                      ? " · Duplicate of #" + (f.duplicate + 1)
                      : ""}
                  </small>
                </button>
              ))}
            </aside>
            <section>
              {map ? (
                <Suspense
                  fallback={<div aria-busy="true">Loading exposure map…</div>}
                >
                  <Exposure
                    links={s.links || []}
                    file={i}
                    ids={p.ids}
                    open={choose}
                  />
                </Suspense>
              ) : file.image ? (
                <>
                  <nav>
                    <b>{file.name}</b>
                    <span />
                    <button
                      disabled={!pos}
                      aria-label="Undo"
                      onClick={() => seek(pos - 1)}
                    >
                      <Undo />
                    </button>
                    <button
                      disabled={history.length === pos + 1}
                      aria-label="Redo"
                      onClick={() => seek(pos + 1)}
                    >
                      <Redo />
                    </button>
                    <button onClick={() => flip(!compare)}>
                      <Eye />
                      {compare ? "Preview" : "Original"}
                    </button>
                  </nav>
                  <div className="stage">
                    {image ? (
                      <div className="sheet" style={{ width: zoom + "%" }}>
                        <img
                          src={image}
                          alt="Sensitive original"
                          draggable={false}
                          onPointerDown={(e) => {
                            origin.current = point(e);
                            e.currentTarget.setPointerCapture(e.pointerId);
                          }}
                          onPointerUp={(e) => {
                            if (!origin.current.length) return;
                            const [a, b] = origin.current,
                              [x, y] = point(e);
                            origin.current = [];
                            if (x !== a && y !== b)
                              edit({
                                ...p,
                                manual: [
                                  ...p.manual,
                                  {
                                    x: Math.min(a, x),
                                    y: Math.min(b, y),
                                    w: Math.abs(a - x),
                                    h: Math.abs(b - y),
                                  },
                                ],
                              });
                          }}
                          onLoad={(e) => {
                            const t = e.currentTarget;
                            t.parentElement!.style.setProperty(
                              "--w",
                              String(t.naturalWidth),
                            );
                            t.parentElement!.style.setProperty(
                              "--h",
                              String(t.naturalHeight),
                            );
                          }}
                        />
                        {!compare &&
                          [
                            ...file.findings.map((f) => f.area),
                            ...p.manual,
                          ].map(
                            (r, n) =>
                              r && (
                                <button
                                  key={n}
                                  aria-label={"Region " + (n + 1)}
                                  className={
                                    "box " +
                                    (n >= file.findings.length ||
                                    p.ids.includes(n)
                                      ? "black"
                                      : "")
                                  }
                                  style={{
                                    left: "calc(" + r.x + " * 100% / var(--w))",
                                    top: "calc(" + r.y + " * 100% / var(--h))",
                                    width:
                                      "calc(" + r.w + " * 100% / var(--w))",
                                    height:
                                      "calc(" + r.h + " * 100% / var(--h))",
                                  }}
                                  onClick={() =>
                                    n < file.findings.length
                                      ? toggle(n)
                                      : edit({
                                          ...p,
                                          manual: p.manual.filter(
                                            (_, j) =>
                                              j !== n - file.findings.length,
                                          ),
                                        })
                                  }
                                />
                              ),
                          )}
                      </div>
                    ) : (
                      file.status
                    )}
                  </div>
                  <nav>
                    Drag to cover · Click a region to toggle
                    <span />
                    <input
                      aria-label="Zoom"
                      type="range"
                      min="50"
                      max="300"
                      value={zoom}
                      onChange={(e) => scale(+e.target.value)}
                    />
                    {zoom}%
                  </nav>
                </>
              ) : (
                <div className="text">
                  <h3>{file.name}</h3>
                  {file.status}
                  {file.members.map((m, n) => (
                    <small key={n}>
                      {n + 1}. {m}
                    </small>
                  ))}
                  <p>
                    {file.editable
                      ? "Masked text preview · UTF-8 byte offsets"
                      : "Detection only"}
                  </p>
                  <table className="review">
                    <thead>
                      <tr>
                        <th>Finding</th>
                        <th>Priority</th>
                        <th>Byte</th>
                        <th>Preview</th>
                      </tr>
                    </thead>
                    <tbody>
                      {visible.map(({ f: h, n }) => (
                        <tr key={n}>
                          <td>
                            #{n + 1} {h.category}
                            {h.member !== null && (
                              <small>Member {h.member + 1}</small>
                            )}
                          </td>
                          <td className={h.severity}>{h.severity}</td>
                          <td>{h.start}</td>
                          <td>
                            <code>
                              {p.ids.includes(n) ? "[REDACTED]" : h.masked}
                            </code>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
            <aside>
              <h3>Findings · {file.findings.length}</h3>
              <input
                placeholder="Filter findings"
                aria-label="Filter findings"
                value={query}
                onChange={(e) => search(e.target.value)}
              />
              {file.findings.length > 1 && (
                <>
                  <select
                    aria-label="Sort findings"
                    value={order}
                    onChange={(e) => sort(e.target.value)}
                  >
                    <option value="location">Location ▾</option>
                    <option value="priority">Priority ▾</option>
                    <option value="category">Category ▾</option>
                  </select>
                  {file.editable && visible.length > 0 && (
                    <button onClick={selectVisible}>
                      {allSelected ? "Deselect" : "Select"} filtered ·{" "}
                      {visible.length}
                    </button>
                  )}
                </>
              )}
              {visible.map(({ f, n }) => (
                <label key={n}>
                  <input
                    type="checkbox"
                    disabled={!file.editable}
                    checked={p.ids.includes(n)}
                    onChange={() => toggle(n)}
                  />
                  #{n + 1} {f.category} · {f.severity}
                  <code>{f.masked}</code>
                  <small>
                    {f.confidence} confidence · {f.reason}
                  </small>
                </label>
              ))}
              {file.metadata.length > 0 && (
                <p>Metadata removed on export · {file.metadata.join(", ")}</p>
              )}
              <p>
                {file.image
                  ? "OCR may miss text. Check all regions before sharing. PNG copies discard metadata."
                  : "Findings can be incomplete. Text copies use [REDACTED] and may lose syntax."}
              </p>
              <button
                className="primary"
                disabled={
                  (!count && !file.metadata.length) ||
                  map ||
                  compare ||
                  (file.image && !image)
                }
                onClick={publish}
              >
                <Download />
                Export copy · {count || (file.metadata.length ? "metadata" : 0)}
              </button>
            </aside>
          </fieldset>
        )}
      </main>
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);

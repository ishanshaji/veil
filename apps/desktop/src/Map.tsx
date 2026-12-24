import { useEffect, useRef, useState } from "react";
import cytoscape from "cytoscape";
import { projected, type Link } from "./links";
export function Exposure({
  links,
  file,
  ids,
  open,
}: {
  links: Link[];
  file: number;
  ids: number[];
  open: (n: number) => void;
}) {
  const container = useRef<HTMLDivElement>(null);
  const [filter, set] = useState(""),
    [after, compare] = useState(false);
  const shown = (after ? projected(links, file, ids) : links).filter(
    (l) => !filter || filter === l.category,
  );
  useEffect(() => {
    const graph = cytoscape({
      container: container.current,
      elements: [
        ...[...new Set(shown.flatMap((l) => Object.keys(l.evidence)))].map(
          (f) => ({ data: { id: f, label: "File " + (+f + 1) } }),
        ),
        ...shown.flatMap((l, n) => [
          {
            data: { id: "v" + n, label: l.category + " #" + (n + 1) },
            classes: "shared",
          },
          ...Object.keys(l.evidence).map((f) => ({
            data: { source: f, target: "v" + n },
          })),
        ]),
      ],
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            color: "#94a3b8",
            "background-color": "#60a5fa",
          },
        },
        { selector: ".shared", style: { "background-color": "#2dd4bf" } },
        { selector: "edge", style: { width: 2, "line-color": "#64748b" } },
      ],
      layout: { name: "circle" },
    });
    graph.on("tap", "node,edge", (e) => {
      const id = e.target.isEdge() ? e.target.source().id() : e.target.id();
      if (Number.isInteger(+id)) open(+id);
    });
    return () => {
      graph.destroy();
    };
  }, [filter, after, links, file, ids]);
  return (
    <>
      <nav>
        <select
          aria-label="Category"
          value={filter}
          onChange={(e) => set(e.target.value)}
        >
          <option value="">All identifiers</option>
          {[...new Set(links.map((l) => l.category))].map((c) => (
            <option key={c}>{c}</option>
          ))}
        </select>
        <button onClick={() => compare(!after)}>
          {after ? "Show original" : "Project removals"}
        </button>
      </nav>
      <small>
        {after ? "Estimate for current selections only. " : ""}
        {shown.length} shared values. Matches do not prove identity.
      </small>
      <div ref={container} style={{ height: 260 }} />
      <table>
        <thead>
          <tr>
            <th>Shared value</th>
            <th>File and finding numbers</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((l, n) => (
            <tr key={n}>
              <td>
                {l.category} #{n + 1}
              </td>
              <td>
                {Object.entries(l.evidence).map(([f, h]) => (
                  <button key={f} onClick={() => open(+f)}>
                    File {+f + 1} · {h.map((x) => "#" + (x + 1)).join(", ")}
                  </button>
                ))}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

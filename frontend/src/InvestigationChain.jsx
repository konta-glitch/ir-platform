// Investigation chain: how the evidence leads to the conclusion.
// The view (blocks, typed wires, filters, detail panel with connections) is an
// idea from TRUDI, https://github.com/nebulae/trudi (MIT, Copyright (c) 2026
// Trinity Harrison). Layout and code are our own; no graph library is used.
import { useCallback, useEffect, useMemo, useRef, useState } from "react";

const API = "/api";
const W = 216, H = 88, GAP_X = 78, GAP_Y = 14, HEAD = 34;

const KIND = {
  evidence:   { label: "Evidence", color: "#5DCAA5" },
  source:     { label: "Sources", color: "#8a93a6" },
  finding:    { label: "Findings", color: "#E24B4A" },
  combined:   { label: "Combined findings", color: "#EF9F27" },
  review:     { label: "Review", color: "#7f77dd" },
  step:       { label: "Agent steps", color: "#378ADD" },
  verdict:    { label: "Agent verdict", color: "#378ADD" },
  conclusion: { label: "Conclusion", color: "#5DCAA5" },
};
const WIRE = {
  contains:     { label: "contains", color: "#4a5163" },
  found_in:     { label: "found in this source", color: "#5DCAA5" },
  corroborates: { label: "also seen here (supports)", color: "#378ADD", dash: "6 4" },
  combines:     { label: "combined into", color: "#EF9F27" },
  reviewed:     { label: "went to review", color: "#7f77dd" },
  contradicts:  { label: "review found evidence against it", color: "#E24B4A", dash: "2 4" },
  examined:     { label: "examined by the agent", color: "#378ADD", dash: "2 4" },
  next:         { label: "next agent step", color: "#378ADD" },
  supports:     { label: "conclusion rests on it", color: "#5DCAA5" },
};
const SEV = { critical: "#E24B4A", high: "#D85A30", medium: "#EF9F27", low: "#378ADD", info: "#888" };
const TIER_C = { CONFIRMED: "#5DCAA5", LIKELY: "#378ADD", SUSPECTED: "#EF9F27", UNCONFIRMED: "#999" };
const VERDICT_C = { SUPPORTED: "#5DCAA5", CONTRADICTED: "#E24B4A", UNVERIFIABLE: "#EF9F27", NOT_REVIEWED: "#888" };

function colorOf(n) {
  if (n.kind === "review") return VERDICT_C[n.verdict] || "#888";
  if (n.refused) return SEV.critical;
  return SEV[n.severity] || KIND[n.kind].color;
}

// Layered layout: one column per stage. Order inside a column follows the
// average position of the neighbours, which keeps most wires from crossing.
// A long column is folded into several narrow ones so the whole stays readable.
function layout(nodes, edges, columns) {
  const used = columns.filter(c => nodes.some(n => n.column === c));
  const cols = used.map(c => nodes.filter(n => n.column === c));
  const rowsIn = col => (col[0].kind === "step" ? col.length
    : Math.max(10, Math.ceil(Math.sqrt(col.length * 3))));
  const step = H + GAP_Y;
  const near = {}, y = {};
  nodes.forEach(n => { near[n.id] = []; });
  edges.forEach(e => { near[e.source].push(e.target); near[e.target].push(e.source); });
  const place = col => {
    const rows = Math.min(col.length, rowsIn(col));
    col.forEach((n, i) => { y[n.id] = (i % rowsIn(col) - (rows - 1) / 2) * step; });
  };
  cols.forEach(place);
  for (let pass = 0; pass < 8; pass++) {
    (pass % 2 ? [...cols].reverse() : cols).forEach(col => {
      // Agent steps stay in the order in which they happened.
      if (col[0].kind === "step") return;
      const want = {};
      col.forEach(n => {
        const v = near[n.id].map(i => y[i]);
        want[n.id] = v.length ? v.reduce((a, b) => a + b, 0) / v.length : y[n.id];
      });
      if (col.length <= rowsIn(col)) col.sort((a, b) => want[a.id] - want[b.id]);
      place(col);
    });
  }
  const top = Math.min(...Object.values(y));
  const pos = {}, heads = [];
  let x = 20;
  cols.forEach((col, i) => {
    const rows = rowsIn(col), parts = Math.ceil(col.length / rows);
    col.forEach((n, j) => { pos[n.id] = { x: x + Math.floor(j / rows) * (W + 16), y: HEAD + 20 + y[n.id] - top }; });
    const width = parts * (W + 16) - 16;
    heads.push({ name: used[i], x, width });
    x += width + GAP_X;
  });
  return { pos, heads, width: x - GAP_X + 20, height: HEAD + 40 + Math.max(...Object.values(y)) - top + H };
}

// Everything that leads to a block and everything that follows from it.
function pathThrough(id, edges) {
  const walk = (from, to) => {
    const seen = new Set([id]), queue = [id];
    while (queue.length) {
      const at = queue.pop();
      edges.forEach(e => { if (e[from] === at && !seen.has(e[to])) { seen.add(e[to]); queue.push(e[to]); } });
    }
    return seen;
  };
  return new Set([...walk("target", "source"), ...walk("source", "target")]);
}

const label = { fontSize: 11, color: "#8f8f8f", textTransform: "uppercase", letterSpacing: .5, margin: "12px 0 4px" };

export default function InvestigationChain({ incidentId, refreshKey }) {
  const [chain, setChain] = useState(null);
  const [failed, setFailed] = useState(false);
  const [all, setAll] = useState(false);
  const [hidden, setHidden] = useState(() => new Set());
  const [selected, setSelected] = useState(null);
  const [full, setFull] = useState(false);
  const [view, setView] = useState({ x: 0, y: 0, k: 1 });
  const box = useRef(null);
  const drag = useRef(null);
  const fitted = useRef(true);  // false once the user has moved or zoomed

  useEffect(() => {
    let live = true;
    fetch(`${API}/incidents/${incidentId}/chain${all ? "?all=true" : ""}`)
      .then(r => r.ok ? r.json() : Promise.reject())
      .then(d => { if (live) { setChain(d); setFailed(false); } })
      .catch(() => { if (live) setFailed(true); });
    return () => { live = false; };
  }, [incidentId, all, refreshKey]);

  const { nodes, edges, map } = useMemo(() => {
    if (!chain) return { nodes: [], edges: [], map: null };
    const kept = chain.nodes.filter(n => !hidden.has(n.kind));
    const ids = new Set(kept.map(n => n.id));
    const links = chain.edges.filter(e => ids.has(e.source) && ids.has(e.target));
    return { nodes: kept, edges: links, map: kept.length ? layout(kept, links, chain.columns) : null };
  }, [chain, hidden]);

  const fit = useCallback(() => {
    if (!map || !box.current) return;
    const { clientWidth: w, clientHeight: h } = box.current;
    const k = Math.min(w / map.width, h / map.height, 1);
    setView({ k, x: (w - map.width * k) / 2, y: 0 });
    fitted.current = true;
  }, [map]);
  useEffect(() => { fit(); }, [fit, full]);
  // The detail panel takes part of the width.
  const panelOpen = selected !== null;
  useEffect(() => { if (fitted.current) fit(); }, [panelOpen]); // eslint-disable-line

  useEffect(() => {
    if (!full) return;
    const esc = e => { if (e.key === "Escape") setFull(false); };
    window.addEventListener("keydown", esc);
    const before = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => { window.removeEventListener("keydown", esc); document.body.style.overflow = before; };
  }, [full]);

  const zoom = useCallback((factor, cx, cy) => { fitted.current = false; setView(v => {
    const k = Math.min(2, Math.max(.15, v.k * factor));
    const w = box.current?.clientWidth || 0, h = box.current?.clientHeight || 0;
    const px = cx ?? w / 2, py = cy ?? h / 2;
    return { k, x: px - (px - v.x) * (k / v.k), y: py - (py - v.y) * (k / v.k) };
  }); }, []);

  // In the page the wheel must keep scrolling the page, so zooming there needs Ctrl.
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const wheel = e => {
      if (!full && !e.ctrlKey && !e.metaKey) return;
      e.preventDefault();
      const r = el.getBoundingClientRect();
      zoom(Math.exp(-e.deltaY * (e.ctrlKey ? .008 : .0015)), e.clientX - r.left, e.clientY - r.top);
    };
    el.addEventListener("wheel", wheel, { passive: false });
    return () => el.removeEventListener("wheel", wheel);
  }, [full, zoom, map]);

  const lit = useMemo(() => (selected ? pathThrough(selected, edges) : null), [selected, edges]);

  if (failed) return (
    <div style={{ background: "#1a1a1a", border: "1px solid #2a2a2a", borderRadius: 10, padding: 20, fontSize: 13, color: "#aaa" }}>
      The investigation chain could not be loaded.
    </div>
  );
  if (!chain) return null;

  const byId = Object.fromEntries(chain.nodes.map(n => [n.id, n]));
  const sel = selected && nodes.some(n => n.id === selected) ? byId[selected] : null;
  const kinds = Object.keys(KIND).filter(k => chain.nodes.some(n => n.kind === k));
  const wires = Object.keys(WIRE).filter(k => edges.some(e => e.kind === k));
  const button = {
    padding: "4px 10px", borderRadius: 6, fontSize: 12, cursor: "pointer",
    background: "#222", border: "1px solid #3a3a3a", color: "#d5d5d5",
  };
  const goTo = id => {
    setSelected(id);
    const p = map?.pos[id], el = box.current;
    if (p && el) setView(v => ({ ...v, x: el.clientWidth / 2 - (p.x + W / 2) * v.k, y: el.clientHeight / 2 - (p.y + H / 2) * v.k }));
  };

  const text = (title, value, mono) => value ? (
    <>
      <div style={label}>{title}</div>
      <div style={{ fontSize: 12, lineHeight: 1.6, color: "#d5d5d5", wordBreak: "break-word", whiteSpace: "pre-wrap", fontFamily: mono ? "monospace" : "inherit" }}>{value}</div>
    </>
  ) : null;

  return (
    <div style={full ? { position: "fixed", inset: 0, zIndex: 50, background: "#141414", padding: 14, display: "flex", flexDirection: "column" }
      : { background: "#1a1a1a", border: "1px solid #2a2a2a", borderRadius: 10, padding: 20 }}>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center", marginBottom: 8 }}>
        <h3 style={{ margin: 0, fontSize: 15, fontWeight: 500 }}>Investigation chain</h3>
        <span style={{ fontSize: 12, color: "#8f8f8f", marginRight: "auto" }}>
          {chain.findings_shown} of {chain.findings_total} findings · {edges.length} links
        </span>
        {(all || chain.findings_shown < chain.findings_total) && (
          <button style={button} onClick={() => setAll(v => !v)}>{all ? "Show key findings" : "Show all findings"}</button>
        )}
        <button style={button} onClick={() => zoom(1 / 1.25)} aria-label="Zoom out">−</button>
        <button style={button} onClick={() => zoom(1.25)} aria-label="Zoom in">+</button>
        <button style={button} onClick={fit}>Fit</button>
        <button style={button} onClick={() => setFull(v => !v)}>{full ? "Close full screen" : "Full screen"}</button>
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: "4px 14px", marginBottom: 6 }}>
        {kinds.map(k => (
          <label key={k} style={{ display: "flex", alignItems: "center", gap: 5, fontSize: 12, color: "#c4c4c4", cursor: "pointer" }}>
            <input type="checkbox" checked={!hidden.has(k)} style={{ accentColor: "#7f77dd", margin: 0 }}
              onChange={() => setHidden(h => { const n = new Set(h); n.has(k) ? n.delete(k) : n.add(k); return n; })} />
            {KIND[k].label}
          </label>
        ))}
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "4px 14px", marginBottom: 10 }}>
        {wires.map(k => (
          <span key={k} style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 11, color: "#9a9a9a" }}>
            <svg width="22" height="6" aria-hidden="true"><line x1="0" y1="3" x2="22" y2="3" stroke={WIRE[k].color} strokeWidth="2" strokeDasharray={WIRE[k].dash} /></svg>
            {WIRE[k].label}
          </span>
        ))}
      </div>

      <div style={{ display: "flex", gap: 10, flex: full ? 1 : "none", minHeight: 0, height: full ? "auto" : "max(540px, calc(100vh - 330px))" }}>
        <div ref={box}
          onPointerDown={e => {
            if (e.target.closest("[data-block]")) return;
            drag.current = { x: e.clientX - view.x, y: e.clientY - view.y, moved: false };
            e.currentTarget.setPointerCapture(e.pointerId);
          }}
          onPointerMove={e => {
            const d = drag.current;
            if (!d) return;
            d.moved = true;
            fitted.current = false;
            setView(v => ({ ...v, x: e.clientX - d.x, y: e.clientY - d.y }));
          }}
          onPointerUp={() => { if (drag.current && !drag.current.moved) setSelected(null); drag.current = null; }}
          onPointerCancel={() => { drag.current = null; }}
          style={{
            position: "relative", flex: 1, minWidth: 0, overflow: "hidden", borderRadius: 8,
            border: "1px solid #2a2a2a", cursor: "grab", touchAction: "none", backgroundColor: "#0f0f0f",
            backgroundImage: "radial-gradient(#222 1px, transparent 1px)", backgroundSize: "18px 18px",
          }}>
          {map && (
            <div style={{ position: "absolute", left: 0, top: 0, width: map.width, height: map.height, transformOrigin: "0 0", transform: `translate(${view.x}px, ${view.y}px) scale(${view.k})` }}>
              <svg width={map.width} height={map.height} style={{ position: "absolute", inset: 0, overflow: "visible", pointerEvents: "none" }}>
                <defs>
                  {Object.entries(WIRE).map(([k, w]) => (
                    <marker key={k} id={`ic-${k}`} viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto" markerUnits="userSpaceOnUse">
                      <path d="M0 0 L8 4 L0 8 z" fill={w.color} />
                    </marker>
                  ))}
                </defs>
                {edges.map((e, i) => {
                  const a = map.pos[e.source], b = map.pos[e.target];
                  const on = !lit || (lit.has(e.source) && lit.has(e.target));
                  const same = a.x === b.x;
                  const d = same
                    ? `M${a.x + W / 2} ${a.y + H} L${b.x + W / 2} ${b.y - 1}`
                    : (() => {
                        const x1 = a.x + W, y1 = a.y + H / 2, x2 = b.x - 1, y2 = b.y + H / 2;
                        const c = Math.max(40, Math.min(160, (x2 - x1) / 2));
                        return `M${x1} ${y1} C${x1 + c} ${y1} ${x2 - c} ${y2} ${x2} ${y2}`;
                      })();
                  return <path key={i} d={d} fill="none" stroke={WIRE[e.kind].color} strokeWidth={lit && on ? 2.6 : 1.8}
                    strokeDasharray={WIRE[e.kind].dash} opacity={on ? (lit ? .95 : .55) : .07} markerEnd={`url(#ic-${e.kind})`} />;
                })}
              </svg>
              {map.heads.map(c => (
                <div key={c.name} style={{ position: "absolute", left: c.x, top: 8, width: c.width, height: 28, lineHeight: "28px", textAlign: "center", fontSize: 14, fontWeight: 600, color: "#c4c4c4", background: "#222", borderRadius: 6 }}>{c.name}</div>
              ))}
              {nodes.map(n => {
                const p = map.pos[n.id], color = colorOf(n), on = !lit || lit.has(n.id);
                return (
                  <button key={n.id} data-block={n.id} onClick={() => setSelected(selected === n.id ? null : n.id)} title={n.title}
                    style={{
                      position: "absolute", left: p.x, top: p.y, width: W, height: H, padding: "8px 10px", textAlign: "left",
                      background: "#1e1e1e", color: "#e4e4e4", borderRadius: 7, cursor: "pointer", fontFamily: "inherit",
                      border: `1px solid ${selected === n.id ? "#fff" : "#3a3a3a"}`, borderLeft: `4px solid ${color}`,
                      opacity: on ? 1 : .22, overflow: "hidden", display: "flex", flexDirection: "column", gap: 3,
                    }}>
                    <span style={{ display: "flex", justifyContent: "space-between", gap: 6, width: "100%", fontSize: 12.5, color: "#a5a5a5" }}>
                      <span>{/^(FQ|[FSCP])\d/.test(n.id) ? n.id : KIND[n.kind].label.replace(/s$/, "")}</span>
                      <span style={{ color }}>{n.severity || n.badge || ""}</span>
                    </span>
                    <span style={{ fontSize: 14, lineHeight: 1.25, display: "-webkit-box", WebkitLineClamp: 2, WebkitBoxOrient: "vertical", overflow: "hidden", overflowWrap: "anywhere" }}>{n.title}</span>
                    {n.tier && <span style={{ fontSize: 12, fontWeight: 600, color: TIER_C[n.tier], marginTop: "auto" }}>{n.tier}{n.occurrences > 1 ? ` · ×${n.occurrences}` : ""}</span>}
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {sel && (
          <div style={{ width: full ? 380 : 290, flexShrink: 0, overflowY: "auto", background: "#151515", border: "1px solid #2a2a2a", borderRadius: 8, padding: 14 }}>
            <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
              <span style={{ fontSize: 12, fontWeight: 600, color: colorOf(sel) }}>
                {KIND[sel.kind].label.replace(/s$/, "")}{/^(FQ|[FSCP])\d/.test(sel.id) ? ` ${sel.id}` : ""}
              </span>
              <button onClick={() => setSelected(null)} aria-label="Close details" style={{ background: "none", border: "none", color: "#aaa", cursor: "pointer", fontSize: 16, lineHeight: 1 }}>×</button>
            </div>
            <div style={{ fontSize: 14, fontWeight: 500, margin: "6px 0", wordBreak: "break-word" }}>{sel.title}</div>
            {(sel.severity || sel.tier || sel.mitre || sel.triage) && (
              <div style={{ fontSize: 12, color: "#aaa" }}>
                {[sel.severity && `Severity ${sel.severity}`, sel.tier && `evidence ${sel.tier}`, sel.mitre, sel.triage && `marked ${sel.triage.replace(/_/g, " ")}`].filter(Boolean).join(" · ")}
              </div>
            )}
            {text(sel.kind === "step" ? "Reasoning" : "Details", sel.detail)}
            {text("What the evidence supports", sel.claim && `That ${sel.claim}.`)}
            {text("Why the strength was lowered", sel.lowered_because)}
            {text("Quoted against it", sel.quote, true)}
            {text("Best innocent explanation", sel.innocent)}
            {text("Check next", sel.check_next)}
            {text("Query", sel.arguments, true)}
            {text("Result", sel.result, true)}
            {text("Notes", sel.notes?.join("\n"))}
            {text("Where", sel.locator, true)}
            <div style={label}>Connections</div>
            <div style={{ display: "flex", flexDirection: "column", gap: 4, alignItems: "flex-start" }}>
              {edges.filter(e => e.source === sel.id || e.target === sel.id).map((e, i) => {
                const out = e.source === sel.id, other = byId[out ? e.target : e.source];
                return (
                  <button key={i} onClick={() => goTo(other.id)} style={{ ...button, textAlign: "left", fontSize: 12, lineHeight: 1.4, wordBreak: "break-word" }}>
                    {out ? "→" : "←"} <span style={{ color: colorOf(other) }}>{/^(FQ|[FSCP])\d/.test(other.id) ? other.id : KIND[other.kind].label.replace(/s$/, "")}</span> {other.title.slice(0, 70)}
                    <span style={{ color: "#8f8f8f" }}> ({WIRE[e.kind].label})</span>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>
      <div style={{ fontSize: 12, color: "#8f8f8f", marginTop: 8 }}>
        Click a block to see its path from evidence to conclusion. Drag to move; {full ? "scroll" : "Ctrl + scroll"} to zoom.
        {!chain.agent_was_run && " Run the investigation agent to add its steps here."}
      </div>
    </div>
  );
}

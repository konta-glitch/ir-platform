"""
html_chain.py — the investigation chain (investigation_chain.py) drawn inside
the HTML report.

The blocks and wires are laid out here, so the drawing is there without
JavaScript and on paper. The script only adds zoom, the path through a clicked
block, and its details. Layout and colours follow frontend/src/InvestigationChain.jsx.
"""
from __future__ import annotations

import html
import json
import math
import re

W, H, GAP_X, GAP_Y, HEAD = 216, 88, 78, 14, 34
PRINT_WIDTH = 600  # what fits across a portrait page, in CSS pixels

KIND = {
    "evidence": ("Evidence", "#5DCAA5"), "source": ("Source", "#8a93a6"),
    "finding": ("Finding", "#E24B4A"), "combined": ("Combined finding", "#EF9F27"),
    "review": ("Review", "#7f77dd"), "step": ("Agent step", "#378ADD"),
    "verdict": ("Agent verdict", "#378ADD"), "conclusion": ("Conclusion", "#5DCAA5"),
}
WIRE = {  # label, colour, dashes
    "contains": ("contains", "#6b7488", ""),
    "found_in": ("found in this source", "#5DCAA5", ""),
    "corroborates": ("also seen here (supports)", "#378ADD", "6 4"),
    "combines": ("combined into", "#EF9F27", ""),
    "reviewed": ("went to review", "#7f77dd", ""),
    "contradicts": ("review found evidence against it", "#E24B4A", "2 4"),
    "examined": ("examined by the agent", "#378ADD", "2 4"),
    "next": ("next agent step", "#378ADD", ""),
    "supports": ("conclusion rests on it", "#5DCAA5", ""),
}
SEVERITY = {"critical": "#E24B4A", "high": "#D85A30", "medium": "#EF9F27", "low": "#378ADD", "info": "#888"}
VERDICT = {"SUPPORTED": "#5DCAA5", "CONTRADICTED": "#E24B4A", "UNVERIFIABLE": "#EF9F27", "NOT_REVIEWED": "#888"}
_FINDING_ID = re.compile(r"(FQ|[FSCP])\d")


def _esc(value) -> str:
    return html.escape(str(value if value is not None else ""))


def _script_json(obj) -> str:
    """JSON that cannot end the <script> block it stands in."""
    out = json.dumps(obj, ensure_ascii=False)
    for char in "<>&\u2028\u2029":
        out = out.replace(char, f"\\u{ord(char):04x}")
    return out


def _color(node: dict) -> str:
    if node["kind"] == "review":
        return VERDICT.get(node.get("verdict"), "#888")
    if node.get("refused"):
        return SEVERITY["critical"]
    return SEVERITY.get(node.get("severity")) or KIND[node["kind"]][1]


def _name(node: dict) -> str:
    return node["id"] if _FINDING_ID.match(node["id"]) else KIND[node["kind"]][0]


def _layout(nodes: list[dict], edges: list[dict], columns: list[str]) -> tuple[dict, list, int, int]:
    """One column per stage. Order inside a column follows the average position
    of the neighbours, which keeps most wires from crossing; a long column is
    folded into several."""
    cols = [[n for n in nodes if n["column"] == c] for c in columns]
    near: dict[str, list[str]] = {n["id"]: [] for n in nodes}
    for e in edges:
        near[e["source"]].append(e["target"])
        near[e["target"]].append(e["source"])
    y: dict[str, float] = {}

    def rows_in(col):
        return len(col) if col[0]["kind"] == "step" else max(10, math.ceil(math.sqrt(len(col) * 3)))

    def place(col):
        rows = rows_in(col)
        for i, n in enumerate(col):
            y[n["id"]] = (i % rows - (min(len(col), rows) - 1) / 2) * (H + GAP_Y)

    for col in cols:
        place(col)
    for turn in range(8):
        for col in (reversed(cols) if turn % 2 else cols):
            # Agent steps stay in the order in which they happened.
            if col[0]["kind"] == "step" or len(col) > rows_in(col):
                continue
            want = {n["id"]: (sum(y[i] for i in near[n["id"]]) / len(near[n["id"]])
                              if near[n["id"]] else y[n["id"]]) for n in col}
            col.sort(key=lambda n: want[n["id"]])
            place(col)

    top, pos, heads, x = min(y.values()), {}, [], 20
    for name, col in zip(columns, cols):
        rows = rows_in(col)
        for i, n in enumerate(col):
            pos[n["id"]] = (x + i // rows * (W + 16), round(HEAD + 20 + y[n["id"]] - top))
        width = math.ceil(len(col) / rows) * (W + 16) - 16
        heads.append((name, x, width))
        x += width + GAP_X
    return pos, heads, x - GAP_X + 20, round(HEAD + 40 + max(y.values()) - top + H)


def _wire(e: dict, pos: dict) -> str:
    (ax, ay), (bx, by) = pos[e["source"]], pos[e["target"]]
    if ax == bx:
        path = f"M{ax + W // 2} {ay + H} L{bx + W // 2} {by - 1}"
    else:
        x1, y1, x2, y2 = ax + W, ay + H // 2, bx - 1, by + H // 2
        bend = max(40, min(160, (x2 - x1) // 2))
        path = f"M{x1} {y1} C{x1 + bend} {y1} {x2 - bend} {y2} {x2} {y2}"
    _, color, dash = WIRE[e["kind"]]
    dashes = f' stroke-dasharray="{dash}"' if dash else ""
    return f'<path d="{path}" stroke="{color}"{dashes} marker-end="url(#ic-{e["kind"]})"/>'


def _block(n: dict, at: tuple) -> str:
    color = _color(n)
    tier = ""
    if n.get("tier"):
        times = f' · ×{n["occurrences"]}' if (n.get("occurrences") or 1) > 1 else ""
        tier = f'<span class="ic-tier">{_esc(n["tier"])}{_esc(times)}</span>'
    return (f'<button type="button" class="ic-block" data-id="{_esc(n["id"])}" title="{_esc(n["title"])}" '
            f'style="left:{at[0]}px;top:{at[1]}px;border-left-color:{color}">'
            f'<span class="ic-top"><span>{_esc(_name(n))}</span>'
            f'<span style="color:{color}">{_esc(n.get("severity") or n.get("badge"))}</span></span>'
            f'<span class="ic-title">{_esc(n["title"])}</span>{tier}</button>')


def render_chain(chain: dict | None) -> str:
    """The chain as one HTML section, or "" when there are no findings to draw."""
    if not chain or not chain.get("findings_shown"):
        return ""
    nodes, edges = chain["nodes"], chain["edges"]
    pos, heads, width, height = _layout(nodes, edges, chain["columns"])
    used = [k for k in WIRE if any(e["kind"] == k for e in edges)]
    markers = "".join(
        f'<marker id="ic-{k}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" '
        f'orient="auto" markerUnits="userSpaceOnUse"><path d="M0 0 L8 4 L0 8 z" fill="{WIRE[k][1]}"/></marker>'
        for k in used)
    legend = "".join(
        f'<span><svg width="22" height="6" aria-hidden="true"><line x1="0" y1="3" x2="22" y2="3" '
        f'stroke="{WIRE[k][1]}" stroke-width="2" stroke-dasharray="{WIRE[k][2]}"/></svg>{WIRE[k][0]}</span>'
        for k in used)
    titles = "".join(f'<div class="ic-head" style="left:{x}px;width:{w}px">{_esc(name)}</div>'
                     for name, x, w in heads)
    data = _script_json({
        "nodes": {n["id"]: {**n, "name": _name(n), "color": _color(n)} for n in nodes},
        "edges": [[e["source"], e["target"], WIRE[e["kind"]][0]] for e in edges],
        "width": width})
    note = "" if chain.get("agent_was_run") else " The investigation agent was not run, so it has no steps here."
    return (
        f'<style>{_CSS}</style><section class="block ic"><h2>Investigation chain</h2>'
        f'<div class="ic-bar"><span>{int(chain["findings_shown"])} of {int(chain["findings_total"])} findings'
        f' · {len(edges)} links</span>'
        '<button type="button" data-zoom="0.8" aria-label="Zoom out">−</button>'
        '<button type="button" data-zoom="1.25" aria-label="Zoom in">+</button>'
        '<button type="button" data-zoom="fit">Fit</button></div>'
        f'<div class="ic-legend">{legend}</div>'
        f'<div class="ic-main"><div class="ic-scroll"><div class="ic-canvas" '
        f'style="width:{width}px;height:{height}px;--pz:{min(1, PRINT_WIDTH / width):.3f}">'
        f'<svg width="{width}" height="{height}" fill="none" stroke-width="1.8"><defs>{markers}</defs>'
        f'{"".join(_wire(e, pos) for e in edges)}</svg>{titles}'
        f'{"".join(_block(n, pos[n["id"]]) for n in nodes)}</div></div>'
        '<aside class="ic-panel" hidden></aside></div>'
        f'<p class="ic-note">Click a block to see its path from evidence to conclusion.{note}</p>'
        f'</section><script>(() => {{ const CHAIN = {data};{_JS}}})();</script>')


_CSS = """
#layer-chain { width:min(1700px,96vw); margin-left:50%; transform:translateX(-50%); }
.ic-bar { display:flex; gap:8px; align-items:center; font-size:13px; color:var(--ink-dim); }
.ic-bar span { margin-right:auto; }
.ic-bar button, .ic-panel button { background:var(--panel2); color:var(--ink); cursor:pointer;
  border:1px solid var(--line); border-radius:6px; padding:4px 10px; font:inherit; font-size:12px; }
.ic-legend { display:flex; flex-wrap:wrap; gap:4px 14px; margin:10px 0; font-size:11px; color:var(--ink-dim); }
.ic-legend span { display:flex; align-items:center; gap:6px; }
.ic-main { display:flex; gap:10px; height:max(480px,calc(100vh - 260px)); }
.ic-scroll { flex:1; min-width:0; overflow:auto; background:var(--bg); border:1px solid var(--line); border-radius:8px; }
.ic-canvas { position:relative; margin:0 auto; zoom:var(--z,1); }
.ic-canvas svg { position:absolute; inset:0; }
.ic-canvas path { opacity:.6; }
.ic-head { position:absolute; top:8px; height:28px; line-height:28px; text-align:center; font-size:14px;
  font-weight:600; background:var(--panel2); border-radius:6px; }
.ic-block { position:absolute; width:216px; height:88px; padding:8px 10px; text-align:left; font-family:inherit;
  color:var(--ink); background:var(--panel2); border:1px solid var(--line); border-left:4px solid; border-radius:7px;
  cursor:pointer; overflow:hidden; display:flex; flex-direction:column; gap:3px; }
.ic-top { display:flex; justify-content:space-between; gap:6px; font-size:12.5px; color:var(--ink-dim); }
.ic-title { font-size:14px; line-height:1.25; display:-webkit-box; -webkit-line-clamp:2; -webkit-box-orient:vertical;
  overflow:hidden; overflow-wrap:anywhere; }
.ic-tier { margin-top:auto; font-size:12px; font-weight:600; color:var(--ink-dim); }
.ic-canvas.lit .ic-block:not(.on) { opacity:.22; }
.ic-canvas.lit path[stroke]:not(.on) { opacity:.07; }
.ic-canvas.lit path.on { opacity:.95; stroke-width:2.6; }
.ic-block.sel { border-color:var(--ink); }
.ic-panel { width:330px; flex-shrink:0; overflow-y:auto; padding:14px; background:var(--bg);
  border:1px solid var(--line); border-radius:8px; font-size:13px; overflow-wrap:anywhere; }
.ic-panel h3 { font-size:14px; margin:6px 0; }
.ic-panel h4 { font-size:11px; text-transform:uppercase; letter-spacing:.05em; color:var(--ink-dim); margin:12px 0 4px; }
.ic-panel p { margin:0; white-space:pre-wrap; }
.ic-panel button { display:block; text-align:left; margin-bottom:4px; }
.ic-note { font-size:12px; color:var(--ink-dim); margin:8px 0 0; }
@media (max-width:800px) { .ic-main { flex-direction:column; height:auto; } .ic-scroll { max-height:70vh; }
  .ic-panel { width:auto; } }
@media print {
  #layer-chain { width:auto; margin-left:0; transform:none; break-inside:avoid; }
  .ic-bar button, .ic-panel, .ic-note { display:none; }
  .ic-main { display:block; height:auto; } .ic-scroll { overflow:visible; border:0; background:none; }
  .ic-canvas { zoom:var(--pz); margin:0; }
  .ic-block, .ic-head { background:#fff; color:#000; border-color:#999; } .ic-top, .ic-tier { color:#444; }
}
"""

_JS = r"""
  const canvas = document.querySelector('.ic-canvas'), scroll = document.querySelector('.ic-scroll');
  const panel = document.querySelector('.ic-panel');
  const blocks = [...canvas.querySelectorAll('.ic-block')], paths = [...canvas.querySelectorAll('svg > path')];
  let z = 1, selected = null, fitted = true;   // fitted: the user has not zoomed

  function zoom(value) { z = Math.min(2, Math.max(.2, value)); canvas.style.setProperty('--z', z); }
  function fit() {
    if (!scroll.clientWidth) return;   // the tab is not open yet
    zoom(Math.min(1, (scroll.clientWidth - 16) / CHAIN.width));
    fitted = true;
  }
  window.fitChain = fit;
  window.addEventListener('resize', () => { if (fitted) fit(); });

  // Everything that leads to a block and everything that follows from it.
  function pathThrough(id) {
    const all = new Set([id]);
    for (const [from, to] of [[1, 0], [0, 1]]) {
      const seen = new Set([id]), queue = [id];
      while (queue.length) {
        const at = queue.pop();
        for (const e of CHAIN.edges) if (e[from] === at && !seen.has(e[to])) { seen.add(e[to]); queue.push(e[to]); }
      }
      seen.forEach(i => all.add(i));
    }
    return all;
  }
  // Text goes in as text, never as HTML: it comes from the examined machine.
  function add(tag, text, parent = panel) {
    const el = document.createElement(tag); el.textContent = text; parent.append(el); return el;
  }
  function select(id, move) {
    selected = id;
    const lit = id === null ? null : pathThrough(id);
    canvas.classList.toggle('lit', !!lit);
    blocks.forEach(b => {
      b.classList.toggle('on', !!lit && lit.has(b.dataset.id));
      b.classList.toggle('sel', b.dataset.id === id);
    });
    paths.forEach((p, i) => p.classList.toggle('on', !!lit && lit.has(CHAIN.edges[i][0]) && lit.has(CHAIN.edges[i][1])));
    panel.hidden = id === null;
    if (fitted) fit();   // the panel takes part of the width
    panel.replaceChildren();
    if (id === null) return;
    if (move) blocks.find(b => b.dataset.id === id).scrollIntoView({ block: 'nearest', inline: 'nearest' });
    const n = CHAIN.nodes[id];
    add('span', n.name).style.color = n.color;
    add('h3', n.title);
    const facts = [n.severity && 'Severity ' + n.severity, n.tier && 'evidence ' + n.tier, n.mitre,
                   n.triage && 'marked ' + n.triage.replace(/_/g, ' ')].filter(Boolean);
    if (facts.length) add('p', facts.join(' · '));
    for (const [title, value] of [
      [n.kind === 'step' ? 'Reasoning' : 'Details', n.detail], ['What the evidence supports', n.claim && `That ${n.claim}.`],
      ['Why the strength was lowered', n.lowered_because], ['Quoted against it', n.quote],
      ['Best innocent explanation', n.innocent], ['Check next', n.check_next], ['Query', n.arguments],
      ['Result', n.result], ['Notes', (n.notes || []).join('\n')], ['Where', n.locator]])
      if (value) { add('h4', title); add('p', value); }
    add('h4', 'Connections');
    for (const [from, to, kind] of CHAIN.edges) {
      if (from !== id && to !== id) continue;
      const other = CHAIN.nodes[from === id ? to : from];
      add('button', `${from === id ? '→' : '←'} ${other.name}: ${other.title.slice(0, 70)} (${kind})`)
        .onclick = () => select(other.id, true);
    }
    panel.scrollTop = 0;
  }
  blocks.forEach(b => { b.onclick = () => select(selected === b.dataset.id ? null : b.dataset.id); });
  canvas.onclick = e => { if (!e.target.closest('.ic-block')) select(null); };
  document.querySelectorAll('.ic-bar button').forEach(b => {
    b.onclick = () => {
      if (b.dataset.zoom === 'fit') return fit();
      fitted = false;
      zoom(z * Number(b.dataset.zoom));
    };
  });
"""

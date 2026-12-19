"""Generate the self-contained interactive HTML graph report."""

from __future__ import annotations

import json
from typing import Any


def _embedded_json(payload: dict[str, Any]) -> str:
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return (
        text.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_html(payload: dict[str, Any]) -> str:
    """Render a single-file, offline HTML report from a findings payload."""
    return (
        _TEMPLATE.replace("%%STYLE%%", _STYLE)
        .replace("%%PAYLOAD%%", _embedded_json(payload))
        .replace("%%SCRIPT%%", _SCRIPT)
    )


_STYLE = r"""
:root {
  color-scheme: dark;
  --bg: #060a12;
  --panel: #0b1322;
  --panel-2: #0f1a2d;
  --line: #1e2d46;
  --line-soft: rgba(111, 147, 199, 0.16);
  --text: #e7effc;
  --muted: #8b9ab3;
  --dim: #58677f;
  --accent: #38bdf8;
  --accent-2: #a78bfa;
  --host: #38bdf8;
  --port: #2dd4bf;
  --high: #ff4d6d;
  --medium: #ffb020;
  --low: #4cc9f0;
  --info: #8b9bb4;
  --ok: #36d399;
  --font: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
}
* { box-sizing: border-box; }
html, body { height: 100%; }
body {
  margin: 0;
  overflow: hidden;
  color: var(--text);
  background: var(--bg);
  font: 13px/1.5 var(--font);
  -webkit-font-smoothing: antialiased;
  text-rendering: optimizeLegibility;
}
[hidden] { display: none !important; }
button, input { font: inherit; }
button { color: inherit; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.mono { font-family: var(--mono); }
html[data-theme="light"] { filter: invert(0.92) hue-rotate(180deg); background: #ffffff; }
html[data-theme="light"] body { background-color: #ffffff; }
.theme-icon { display: inline-block; font-size: 12px; line-height: 1; }
.theme-moon { display: none; }
html[data-theme="light"] .theme-sun { display: none; }
html[data-theme="light"] .theme-moon { display: inline-block; }
::selection { background: rgba(56, 189, 248, 0.3); }
::-webkit-scrollbar { width: 9px; height: 9px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: #24344f; border-radius: 99px; border: 2px solid transparent; background-clip: content-box; }
::-webkit-scrollbar-thumb:hover { background: #385173; background-clip: content-box; }
.skip-link { position: absolute; left: -999px; top: 6px; z-index: 100; padding: 8px 12px; background: var(--accent); color: #04101b; border-radius: 6px; }
.skip-link:focus { left: 10px; }

/* top bar */
.topbar {
  height: 68px;
  display: flex;
  align-items: center;
  gap: 18px;
  padding: 0 20px;
  background: linear-gradient(180deg, rgba(10, 17, 30, 0.97), rgba(6, 11, 20, 0.93));
  border-bottom: 1px solid var(--line-soft);
  position: relative;
  z-index: 20;
}
.brand { display: flex; align-items: center; gap: 11px; flex-shrink: 0; }
.brand svg { width: 34px; height: 34px; color: var(--accent); filter: drop-shadow(0 0 9px rgba(56, 189, 248, 0.35)); }
.brand-name { font-size: 15px; font-weight: 800; letter-spacing: 0.2em; color: #f3f9ff; }
.brand-sub { margin-top: 1px; font-size: 9.5px; letter-spacing: 0.15em; text-transform: uppercase; color: var(--muted); }
.search-shell { position: relative; flex: 1 1 280px; max-width: 600px; margin: 0 auto; min-width: 120px; }
.search-shell input {
  width: 100%; height: 38px;
  padding: 0 94px 0 36px;
  border: 1px solid var(--line); border-radius: 10px;
  background: rgba(5, 12, 23, 0.9); color: var(--text);
  outline: none;
  box-shadow: inset 0 1px 2px rgba(0, 0, 0, 0.25);
}
.search-shell input::placeholder { color: #63758f; }
.search-shell input:focus { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.14); }
.search-icon { position: absolute; left: 11px; top: 50%; width: 17px; height: 17px; transform: translateY(-50%); fill: none; stroke: var(--muted); stroke-width: 1.8; stroke-linecap: round; pointer-events: none; }
.search-count { position: absolute; right: 38px; top: 50%; transform: translateY(-50%); font-size: 10.5px; color: var(--muted); pointer-events: none; white-space: nowrap; }
.slash-hint { position: absolute; right: 10px; top: 50%; transform: translateY(-50%); min-width: 19px; padding: 1px 5px; border: 1px solid var(--line); border-radius: 5px; color: var(--dim); font: 10px/1.5 var(--mono); text-align: center; pointer-events: none; }
.top-meta { display: flex; flex-direction: column; align-items: flex-end; gap: 2px; flex-shrink: 0; }
.version-pill { padding: 2px 8px; border: 1px solid rgba(56, 189, 248, 0.35); border-radius: 99px; background: rgba(56, 189, 248, 0.09); color: #a9e7ff; font: 11px/1.5 var(--mono); }
.generated { max-width: 150px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 10px; color: var(--muted); }
.top-links { display: flex; gap: 7px; flex-shrink: 0; }
.top-link { padding: 6px 9px; border: 1px solid var(--line-soft); border-radius: 8px; color: var(--muted); font-size: 10.5px; white-space: nowrap; }
.top-link:hover { color: var(--accent); border-color: rgba(56, 189, 248, 0.35); text-decoration: none; }
.theme-toggle { height: 30px; display: inline-flex; align-items: center; gap: 5px; flex-shrink: 0; padding: 0 8px; border: 1px solid var(--line-soft); border-radius: 8px; background: transparent; color: var(--muted); cursor: pointer; font-size: 10.5px; white-space: nowrap; }
.theme-toggle:hover { color: var(--text); border-color: rgba(56, 189, 248, 0.35); }

/* workspace */
.workspace {
  height: calc(100vh - 68px);
  display: grid;
  grid-template-columns: 288px minmax(0, 1fr) 408px;
  gap: 1px;
  background: var(--line-soft);
}
.sidebar, .inspector { background: rgba(8, 13, 24, 0.97); min-height: 0; overflow-y: auto; }
.sidebar { padding: 14px; }
.inspector { outline: none; scroll-behavior: smooth; }
.card { padding: 13px; margin-bottom: 11px; border: 1px solid var(--line-soft); border-radius: 13px; background: linear-gradient(165deg, rgba(17, 29, 49, 0.78), rgba(10, 17, 30, 0.8)); }
.eyebrow { margin: 0 0 9px; font-size: 9.5px; font-weight: 800; letter-spacing: 0.17em; text-transform: uppercase; color: var(--muted); }
.stat-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 7px; }
.stat { padding: 8px 10px; border: 1px solid var(--line-soft); border-radius: 9px; background: rgba(4, 9, 18, 0.48); }
.stat .num { font: 700 21px/1.1 var(--mono); color: #f4f9ff; }
.stat .lbl { margin-top: 3px; font-size: 9.5px; letter-spacing: 0.1em; text-transform: uppercase; color: var(--muted); }
.severity-bar { display: flex; height: 7px; margin-top: 10px; overflow: hidden; border-radius: 99px; background: #101b2c; }
.sev-seg { display: block; height: 100%; min-width: 0; }
.sev-seg.high, .sev-dot.high { background: var(--high); }
.sev-seg.medium, .sev-dot.medium { background: var(--medium); }
.sev-seg.low, .sev-dot.low { background: var(--low); }
.sev-seg.info, .sev-dot.info { background: var(--info); }
.sev-dot.none { background: transparent; border: 1px solid #435572; }
.sev-dot { display: inline-block; width: 7px; height: 7px; flex: 0 0 auto; border-radius: 50%; }
.sev-dot.high { box-shadow: 0 0 7px rgba(255, 77, 109, 0.72); }
.control-block { margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--line-soft); }
.switch-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.control-title { font-size: 12px; color: #d8e4f6; }
.switch { position: relative; width: 35px; height: 20px; flex: 0 0 auto; padding: 0; border: 1px solid var(--line); border-radius: 99px; background: #0c1626; cursor: pointer; transition: background 0.16s ease, border-color 0.16s ease; }
.switch span { position: absolute; top: 2px; left: 2px; width: 14px; height: 14px; border-radius: 50%; background: #687a96; transition: transform 0.16s ease, background 0.16s ease; }
.switch[aria-checked="true"] { background: rgba(56, 189, 248, 0.22); border-color: rgba(56, 189, 248, 0.55); }
.switch[aria-checked="true"] span { transform: translateX(15px); background: var(--accent); box-shadow: 0 0 7px rgba(56, 189, 248, 0.5); }
.switch:disabled { opacity: 0.4; cursor: default; }
.sev-chips { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 11px; }
.chip { display: inline-flex; align-items: center; gap: 5px; padding: 4px 7px; border: 1px solid var(--line-soft); border-radius: 7px; background: transparent; color: var(--muted); cursor: pointer; font-size: 10px; letter-spacing: 0.04em; text-transform: uppercase; transition: border-color 0.15s ease, color 0.15s ease, background 0.15s ease; }
.chip:hover { border-color: #395274; color: var(--text); }
.chip.active { background: rgba(56, 189, 248, 0.09); border-color: rgba(56, 189, 248, 0.38); color: #e9f5ff; }
.chip .chip-count { color: #d4b0b9; font-family: var(--mono); font-size: 9px; }
.chip.active .chip-count { color: #bfd4ea; }
.control-note { margin: 9px 0 0; color: var(--dim); font-size: 10px; line-height: 1.4; }
.legend { display: flex; flex-wrap: wrap; gap: 10px 14px; margin-top: 12px; padding-top: 11px; border-top: 1px solid var(--line-soft); color: var(--muted); font-size: 10px; }
.legend-swatch { display: inline-block; width: 8px; height: 8px; margin-right: 4px; border-radius: 50%; background: var(--host); vertical-align: 0; }
.legend-swatch.port { background: var(--port); border-radius: 2px; }
.legend-swatch.finding { background: var(--high); transform: rotate(45deg); border-radius: 1px; width: 6px; height: 6px; }
.section-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.section-head .eyebrow { margin-bottom: 0; }
.count-tag { display: inline-block; padding: 1px 6px; border: 1px solid var(--line-soft); border-radius: 99px; color: var(--muted); font: 10px/1.5 var(--mono); }
.scope-card { margin-bottom: 8px; }
.scope-list { margin-top: 9px; }
.scope-host { margin-bottom: 7px; }
.scope-host.dim { opacity: 0.3; }
.scope-host-btn { width: 100%; display: block; padding: 5px 6px; border: 0; border-radius: 8px; background: transparent; cursor: pointer; text-align: left; }
.scope-host-btn:hover { background: rgba(56, 189, 248, 0.08); }
.scope-host-line { display: flex; align-items: center; gap: 7px; }
.host-pip { width: 8px; height: 8px; flex: 0 0 auto; border: 1px solid #84dcff; border-radius: 50%; background: rgba(56, 189, 248, 0.2); box-shadow: 0 0 6px rgba(56, 189, 248, 0.35); }
.scope-addr { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font: 600 12px var(--mono); color: #e2f3ff; }
.scope-badge { min-width: 17px; padding: 0 4px; border-radius: 99px; background: #12243a; color: #8dbbd5; font: 9.5px/1.6 var(--mono); text-align: center; }
.scope-sub { display: block; margin-left: 15px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--dim); font-size: 10px; }
.scope-ports { margin-left: 11px; padding-left: 11px; border-left: 1px solid var(--line-soft); }
.scope-port { width: 100%; display: flex; align-items: center; gap: 6px; padding: 4px 5px; border: 0; border-radius: 6px; background: transparent; cursor: pointer; text-align: left; }
.scope-port:hover { background: rgba(45, 212, 191, 0.08); }
.scope-port.dim { opacity: 0.3; }
.port-tag { min-width: 57px; font: 11px var(--mono); color: #a7e6de; }
.port-name { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #a6b7cf; font-size: 10.5px; }
.scope-count { color: #7d93ad; font: 9px var(--mono); }
.scope-empty { padding: 3px 5px; color: var(--dim); font-size: 10px; }
.sidebar-foot { margin: 2px 3px 20px; color: #4f6079; font-size: 9.5px; line-height: 1.5; }

/* graph */
.graph-wrap {
  position: relative; min-width: 0; min-height: 0; overflow: hidden;
  background-color: #060b15;
  background-image: radial-gradient(ellipse at 50% 35%, rgba(25, 72, 114, 0.24), transparent 64%), linear-gradient(rgba(86, 125, 169, 0.075) 1px, transparent 1px), linear-gradient(90deg, rgba(86, 125, 169, 0.075) 1px, transparent 1px);
  background-size: auto, 40px 40px, 40px 40px;
}
#graph { display: block; width: 100%; height: 100%; cursor: grab; outline: none; touch-action: none; user-select: none; }
#graph.dragging { cursor: grabbing; }
.graph-toolbar { position: absolute; z-index: 3; top: 14px; left: 16px; right: 16px; display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; pointer-events: none; }
.graph-caption { max-width: calc(100% - 130px); padding: 7px 11px; border: 1px solid var(--line-soft); border-radius: 9px; background: rgba(6, 12, 22, 0.8); color: var(--muted); font-size: 11px; backdrop-filter: blur(8px); }
.graph-actions { display: flex; align-items: center; gap: 5px; pointer-events: auto; }
.icon-btn, .text-btn { height: 30px; border: 1px solid var(--line-soft); border-radius: 8px; background: rgba(8, 15, 27, 0.86); color: #bfd3ec; cursor: pointer; }
.icon-btn { width: 30px; padding: 0; font: 700 18px/1 var(--mono); }
.text-btn { padding: 0 10px; font-size: 11px; }
.icon-btn:hover, .text-btn:hover { border-color: rgba(56, 189, 248, 0.48); color: #fff; background: #102039; }
.graph-hint { position: absolute; z-index: 3; left: 16px; bottom: 13px; padding: 5px 9px; border: 1px solid var(--line-soft); border-radius: 7px; background: rgba(6, 12, 22, 0.72); color: #6f829d; font-size: 10px; pointer-events: none; }
.graph-hint span { margin: 0 4px; color: #3f5672; }
.graph-empty { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 4px; padding: 30px; text-align: center; }
.graph-empty .empty-icon { font-size: 40px; line-height: 1; color: #46648a; }
.graph-empty h2 { margin: 8px 0 0; font-size: 17px; }
.graph-empty p { margin: 2px 0 0; max-width: 330px; color: var(--muted); }

/* svg nodes & edges */
#viewport { transform-origin: 0 0; }
.edge { fill: none; stroke: rgba(102, 136, 181, 0.3); stroke-width: 1.2; }
.edge.finding-edge { stroke: rgba(132, 154, 184, 0.24); stroke-dasharray: 2 5; }
.edge.active { stroke: rgba(56, 189, 248, 0.9); stroke-width: 1.7; filter: drop-shadow(0 0 3px rgba(56, 189, 248, 0.45)); }
.node { cursor: pointer; }
.node:focus { outline: none; }
.node:focus-visible .host-ring, .node:focus-visible .port-box, .node:focus-visible .finding-box { stroke: #ffffff; stroke-width: 2.2; }
.node.dim { opacity: 0.18; }
.node.hit .host-ring, .node.hit .port-box, .node.hit .finding-box { stroke: #ffffff; }
.node.selected .host-ring, .node.selected .port-box, .node.selected .finding-box { stroke: #ffffff; stroke-width: 2.2; filter: drop-shadow(0 0 6px rgba(255, 255, 255, 0.55)); }
.node.selected .host-halo { stroke: rgba(125, 211, 252, 0.75); fill: rgba(56, 189, 248, 0.1); }
.host-halo { fill: rgba(56, 189, 248, 0.055); stroke: rgba(56, 189, 248, 0.2); stroke-width: 1; stroke-dasharray: 2 5; }
.host-disc { fill: #0e2438; }
.host-ring { fill: none; stroke: var(--host); stroke-width: 1.8; filter: drop-shadow(0 0 5px rgba(56, 189, 248, 0.3)); }
.host-icon { fill: none; stroke: #d8f5ff; stroke-width: 1.7; stroke-linecap: round; stroke-linejoin: round; }
.host-icon-node { fill: #d8f5ff; stroke: none; }
.node-label { fill: #f0f8ff; font-size: 12.5px; font-weight: 700; text-anchor: middle; paint-order: stroke; stroke: #060b14; stroke-width: 4px; stroke-linejoin: round; }
.node-sublabel { fill: #94a9c5; font-size: 10px; text-anchor: middle; paint-order: stroke; stroke: #060b14; stroke-width: 4px; stroke-linejoin: round; }
.node-badge { fill: #09182a; stroke: rgba(56, 189, 248, 0.5); stroke-width: 1; }
.node-badge-text { fill: #d8f5ff; font: 700 9.5px var(--mono); text-anchor: middle; dominant-baseline: central; }
.port-box { fill: rgba(10, 26, 38, 0.96); stroke: rgba(45, 212, 191, 0.72); stroke-width: 1.25; }
.port-node:hover .port-box { fill: rgba(16, 43, 56, 0.98); filter: drop-shadow(0 0 7px rgba(45, 212, 191, 0.32)); }
.port-node[data-top="high"] .port-box { stroke: var(--high); }
.port-node[data-top="medium"] .port-box { stroke: var(--medium); }
.port-node[data-top="low"] .port-box { stroke: var(--low); }
.port-text { fill: #e4ffff; font: 700 13.5px var(--mono); text-anchor: middle; }
.port-name { fill: #96c6cc; font-size: 9.5px; text-anchor: middle; letter-spacing: 0.05em; }
.port-badge circle { stroke: #07101a; stroke-width: 1; }
.port-badge.high circle { fill: var(--high); }
.port-badge.medium circle { fill: var(--medium); }
.port-badge.low circle { fill: var(--low); }
.port-badge.info circle { fill: var(--info); }
.port-badge-text { fill: #07101a; font: 700 9px var(--mono); text-anchor: middle; dominant-baseline: central; }
.finding-box { fill: rgba(10, 19, 32, 0.97); stroke: var(--info); stroke-width: 1.15; }
.finding-bar { fill: var(--info); }
.finding-node.high .finding-box { stroke: rgba(255, 77, 109, 0.76); }
.finding-node.high .finding-bar { fill: var(--high); }
.finding-node.medium .finding-box { stroke: rgba(255, 176, 32, 0.76); }
.finding-node.medium .finding-bar { fill: var(--medium); }
.finding-node.low .finding-box { stroke: rgba(76, 201, 240, 0.76); }
.finding-node.low .finding-bar { fill: var(--low); }
.finding-node.info .finding-box { stroke: rgba(139, 155, 180, 0.65); }
.finding-node.info .finding-bar { fill: var(--info); }
.finding-kind { fill: #879cb8; font-size: 7.8px; font-weight: 700; letter-spacing: 0.12em; text-transform: uppercase; }
.finding-label { fill: #e7f1fd; font-size: 10.5px; font-weight: 600; }

/* inspector */
.inspector-inner { padding: 20px 20px 44px; }
.overview h1 { margin: 2px 0 5px; font-size: 23px; line-height: 1.15; letter-spacing: -0.015em; color: #f4f9ff; }
.lede { margin: 0 0 15px; color: #9db0c9; font-size: 12.5px; line-height: 1.55; }
.callout { padding: 10px 12px; margin-bottom: 19px; border: 1px solid rgba(56, 189, 248, 0.18); border-left: 2px solid rgba(56, 189, 248, 0.65); border-radius: 8px; background: rgba(56, 189, 248, 0.045); color: #a9bdd6; font-size: 11.5px; }
.detail-section { margin-top: 21px; }
.detail-section > h3, .detail-section .section-head h3, .detail-section h3 { margin: 0; font-size: 12.5px; font-weight: 700; color: #deebfc; letter-spacing: 0.02em; }
.section-meta { margin-top: 6px; }
.badge-row { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 8px; }
.pill { display: inline-flex; align-items: center; gap: 4px; padding: 3px 7px; border: 1px solid transparent; border-radius: 99px; font-size: 9.5px; font-weight: 700; line-height: 1.3; letter-spacing: 0.05em; text-transform: uppercase; white-space: nowrap; }
.pill.sev-pill.high { color: #ff96a8; background: rgba(255, 77, 109, 0.12); border-color: rgba(255, 77, 109, 0.34); }
.pill.sev-pill.medium { color: #ffc466; background: rgba(255, 176, 32, 0.12); border-color: rgba(255, 176, 32, 0.32); }
.pill.sev-pill.low { color: #90dff5; background: rgba(76, 201, 240, 0.1); border-color: rgba(76, 201, 240, 0.3); }
.pill.sev-pill.info { color: #acb9cd; background: rgba(139, 155, 180, 0.1); border-color: rgba(139, 155, 180, 0.28); }
.pill.ghost { color: #9eafc7; background: rgba(113, 133, 163, 0.08); border-color: var(--line-soft); font-weight: 600; letter-spacing: 0.04em; }
.pill.sev-pill strong { font-family: var(--mono); font-size: 10px; font-weight: 700; }
.top-findings { margin-top: 10px; display: flex; flex-direction: column; gap: 5px; }
.top-finding { width: 100%; display: flex; align-items: center; gap: 8px; padding: 7px 8px; border: 1px solid transparent; border-radius: 7px; background: transparent; cursor: pointer; text-align: left; }
.top-finding:hover { background: rgba(56, 189, 248, 0.07); border-color: var(--line-soft); }
.top-finding.static { cursor: default; }
.tf-title { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #dbe8f9; font-size: 11.5px; }
.tf-target { flex: 0 0 auto; max-width: 130px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #7086a3; font: 10px var(--mono); }
.empty-note { margin: 8px 0 0; color: var(--dim); font-size: 11.5px; line-height: 1.55; }
.detail-nav { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-bottom: 15px; }
.back-link, .crumb { padding: 3px 7px; border: 1px solid var(--line-soft); border-radius: 6px; background: rgba(9, 17, 30, 0.6); color: #9fb6d2; cursor: pointer; font-size: 10.5px; }
.back-link:hover, .crumb:hover { border-color: rgba(56, 189, 248, 0.36); color: #e8f6ff; }
.crumb-sep { color: #45617f; font-size: 11px; }
.detail-title h1, h1.detail-title { margin: 2px 0 3px; font-size: 21px; line-height: 1.18; letter-spacing: -0.01em; overflow-wrap: anywhere; }
.detail-sub { margin: 0; color: var(--muted); font: 11px var(--mono); overflow-wrap: anywhere; }
.detail-kicker { margin: 0 0 4px; color: var(--muted); font-size: 10px; letter-spacing: 0.12em; text-transform: uppercase; }
.host-heading-row { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; }
.host-heading-row h1 { margin: 0; }
.host-addr { color: #9dccec; font: 11px var(--mono); }
.chips { display: flex; flex-wrap: wrap; gap: 5px; margin: 8px 0 0; }
.code-chip, .cve { display: inline-block; max-width: 100%; padding: 2px 6px; border: 1px solid var(--line-soft); border-radius: 5px; background: rgba(7, 14, 25, 0.68); color: #a9c3df; font: 10px/1.5 var(--mono); overflow-wrap: anywhere; }
.cve { color: #ff9caf; border-color: rgba(255, 77, 109, 0.26); background: rgba(255, 77, 109, 0.08); }
.cve-row { display: flex; flex-wrap: wrap; gap: 5px; margin: 7px 0 1px; }
.facts { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin: 12px 0 0; }
.fact { min-width: 0; padding: 7px 8px; border: 1px solid var(--line-soft); border-radius: 7px; background: rgba(4, 9, 18, 0.34); }
.fact dt { margin: 0 0 2px; color: var(--dim); font-size: 9px; letter-spacing: 0.08em; text-transform: uppercase; }
.fact dd { margin: 0; color: #d2e1f4; font-size: 11px; overflow-wrap: anywhere; }
.fact.wide { grid-column: 1 / -1; }
.fact code { font-family: var(--mono); font-size: 10.5px; white-space: pre-wrap; overflow-wrap: anywhere; }
.fact dd.mono { font-family: var(--mono); font-size: 10.5px; }
.simple-list { margin: 8px 0 0; padding-left: 18px; color: #a6b9d1; font-size: 11px; line-height: 1.65; overflow-wrap: anywhere; }
.subhead { margin-top: 13px; color: #c2d3ea; font-size: 11px; font-weight: 700; }
.service-list { display: flex; flex-direction: column; gap: 5px; margin-top: 9px; }
.service-row { width: 100%; display: flex; align-items: center; gap: 9px; padding: 7px 8px; border: 1px solid transparent; border-radius: 8px; background: rgba(5, 12, 23, 0.38); cursor: pointer; text-align: left; }
.service-row:hover { border-color: var(--line-soft); background: rgba(56, 189, 248, 0.07); }
.service-port { flex: 0 0 58px; color: #abebdf; font: 700 12px var(--mono); }
.service-port small { color: #6e8d9e; font-size: 9px; font-weight: 400; }
.service-main { flex: 1; min-width: 0; display: block; }
.service-name { display: block; color: #e2edfb; font-size: 11.5px; font-weight: 600; }
.service-ver { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #7f93ad; font-size: 10px; }
.service-side { display: flex; align-items: center; gap: 6px; flex: 0 0 auto; }
.service-hero { display: flex; align-items: center; gap: 13px; margin: 2px 0 13px; }
.port-big { flex: 0 0 auto; padding: 8px 11px; border: 1px solid rgba(45, 212, 191, 0.32); border-radius: 11px; background: rgba(45, 212, 191, 0.075); color: #c7fff7; font: 700 24px/1 var(--mono); }
.port-big small { margin-left: 1px; color: #78b7b4; font-size: 10px; font-weight: 400; }
.service-hero h1 { margin: 0; font-size: 20px; line-height: 1.15; letter-spacing: -0.01em; overflow-wrap: anywhere; }
.service-version { margin: 3px 0 0; color: #9fb4ce; font-size: 11px; overflow-wrap: anywhere; }
.finding-card { margin-top: 10px; padding: 12px 12px 11px; border: 1px solid var(--line-soft); border-left: 3px solid var(--info); border-radius: 10px; background: linear-gradient(160deg, rgba(15, 27, 45, 0.78), rgba(8, 14, 26, 0.82)); }
.finding-card.sev-high { border-left-color: var(--high); }
.finding-card.sev-medium { border-left-color: var(--medium); }
.finding-card.sev-low { border-left-color: var(--low); }
.finding-card.sev-info { border-left-color: var(--info); }
.finding-top { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; }
.finding-id { margin-left: auto; max-width: 100%; overflow-wrap: anywhere; color: #52657f; font: 9.5px/1.4 var(--mono); text-align: right; }
.finding-card h4 { margin: 8px 0 3px; color: #edf5ff; font-size: 13px; font-weight: 650; line-height: 1.38; overflow-wrap: anywhere; }
.evidence-item { margin-top: 8px; padding-top: 7px; border-top: 1px solid rgba(100, 130, 170, 0.11); }
.evidence-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px; margin-bottom: 4px; }
.ev-source { color: #8198b8; font-size: 9.5px; letter-spacing: 0.04em; text-transform: uppercase; overflow-wrap: anywhere; }
.artifact-link { font-size: 10px; color: #7ed7ff; white-space: nowrap; }
.ev-excerpt, pre.raw { margin: 0; padding: 7px 8px; border: 1px solid var(--line-soft); border-radius: 7px; background: rgba(2, 7, 15, 0.55); color: #c5d5e8; font: 10.5px/1.55 var(--mono); white-space: pre-wrap; overflow-wrap: anywhere; max-height: 230px; overflow: auto; }
.next-steps { margin-top: 9px; padding-top: 7px; border-top: 1px solid rgba(100, 130, 170, 0.11); }
.mini-label { color: #7d92ae; font-size: 9px; font-weight: 700; letter-spacing: 0.12em; text-transform: uppercase; }
.next-steps ul { margin: 4px 0 0; padding-left: 17px; color: #b3c5db; font-size: 11px; line-height: 1.55; }
.nse-block { margin-top: 7px; border: 1px solid var(--line-soft); border-radius: 8px; background: rgba(5, 12, 23, 0.35); overflow: hidden; }
.nse-block summary { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 7px 9px; cursor: pointer; color: #bdd5ef; font-size: 11px; list-style: none; }
.nse-block summary::-webkit-details-marker { display: none; }
.nse-block summary::before { content: "▸"; color: #6584a8; margin-right: 4px; }
.nse-block[open] summary::before { content: "▾"; }
.nse-block summary code { flex: 1; overflow-wrap: anywhere; font: 10.5px var(--mono); }
.fold-hint { color: var(--dim); font-size: 9.5px; white-space: nowrap; }
.nse-block pre.raw { border: 0; border-top: 1px solid var(--line-soft); border-radius: 0; max-height: 350px; }
details.fold { margin-top: 9px; }
details.fold > summary { cursor: pointer; color: #a6bfda; font-size: 11px; }
.warning-item { margin-top: 7px; padding: 7px 9px; border: 1px solid rgba(255, 176, 32, 0.15); border-left: 2px solid rgba(255, 176, 32, 0.65); border-radius: 7px; background: rgba(255, 176, 32, 0.035); }
.warning-top { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 5px; color: #7892b1; font-size: 10px; }
.warning-top code { color: #e4b368; font-family: var(--mono); font-size: 10px; overflow-wrap: anywhere; }
.warning-msg { margin-top: 2px; color: #c0d0e4; font-size: 11px; overflow-wrap: anywhere; }
.kv-list { margin-top: 8px; display: flex; flex-direction: column; gap: 4px; }
.kv-row { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 8px; padding: 4px 0; border-bottom: 1px solid rgba(100, 130, 170, 0.09); font-size: 11px; }
.kv-row:last-child { border-bottom: 0; }
.kv-row .muted { color: var(--muted); font-size: 10px; }

@media (max-width: 1280px) {
  .workspace { grid-template-columns: 252px minmax(0, 1fr) 360px; }
  .top-link { font-size: 9.5px; padding: 5px 7px; }
  .generated { display: none; }
}
@media (max-width: 1000px) {
  body { overflow: auto; }
  .topbar { height: auto; flex-wrap: wrap; padding: 10px 14px; gap: 10px; }
  .search-shell { order: 4; flex-basis: 100%; max-width: none; }
  .top-meta { margin-left: auto; }
  .workspace { display: flex; flex-direction: column; height: auto; }
  .sidebar { order: 2; max-height: none; overflow: visible; }
  .graph-wrap { order: 1; height: 62vh; min-height: 430px; }
  .inspector { order: 3; overflow: visible; }
  .sidebar, .inspector { width: 100%; }
  .top-links { order: 3; width: 100%; justify-content: flex-end; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { scroll-behavior: auto !important; transition-duration: 0.01ms !important; animation-duration: 0.01ms !important; }
}
"""


_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<script>
try {
  document.documentElement.dataset.theme = localStorage.getItem("racon-theme") === "light" ? "light" : "dark";
} catch (err) {
  document.documentElement.dataset.theme = "dark";
}
</script>
<title>Racon · Attack surface graph</title>
<style>%%STYLE%%</style>
</head>
<body>
<a class="skip-link" href="#inspector">Skip to details</a>
<header class="topbar">
  <div class="brand">
    <svg viewBox="0 0 40 40" aria-hidden="true" fill="none">
      <path d="M20 3 35 11.5v17L20 37 5 28.5v-17L20 3Z" stroke="currentColor" stroke-width="1.7"/>
      <path d="M20 11 28 15.5v9L20 29l-8-4.5v-9L20 11Z" fill="rgba(56,189,248,.12)" stroke="currentColor" stroke-width="1.4"/>
      <circle cx="20" cy="20" r="2.5" fill="currentColor"/>
      <path d="M20 12.5v5M20 22.5v5M13 15.5l4.5 2.5M22.5 22l4.5 2.5" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>
    </svg>
    <div>
      <div class="brand-name">RACON</div>
      <div class="brand-sub">Attack surface graph</div>
    </div>
  </div>
  <div class="search-shell" role="search">
    <svg class="search-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="10.5" cy="10.5" r="6.5"/><path d="m15.5 15.5 5 5"/></svg>
    <input id="search" type="search" placeholder="Search hosts, ports, CVEs, findings…" aria-label="Search the graph" autocomplete="off" spellcheck="false">
    <span id="search-count" class="search-count" aria-live="polite"></span>
    <kbd class="slash-hint">/</kbd>
  </div>
  <div class="top-meta">
    <span id="tool-version" class="version-pill"></span>
    <span id="generated-at" class="generated"></span>
  </div>
  <button id="theme-toggle" class="theme-toggle" type="button" aria-label="Switch to light mode" title="Switch to light mode">
    <span class="theme-icon theme-sun" aria-hidden="true">☀</span>
    <span class="theme-icon theme-moon" aria-hidden="true">☾</span>
    <span id="theme-label">Light</span>
  </button>
  <nav class="top-links" aria-label="Report files">
    <a class="top-link" href="report.md" target="_blank" rel="noopener">report.md ↗</a>
    <a class="top-link" href="findings.json" target="_blank" rel="noopener">findings.json ↗</a>
  </nav>
</header>
<main class="workspace">
  <aside class="sidebar" aria-label="Scan navigation">
    <section class="card">
      <p class="eyebrow">Scan overview</p>
      <div class="stat-grid">
        <div class="stat"><div class="num" id="stat-hosts">0</div><div class="lbl">hosts</div></div>
        <div class="stat"><div class="num" id="stat-services">0</div><div class="lbl">open ports</div></div>
        <div class="stat"><div class="num" id="stat-findings">0</div><div class="lbl">findings</div></div>
        <div class="stat"><div class="num" id="stat-warnings">0</div><div class="lbl">warnings</div></div>
      </div>
      <div id="severity-bar" class="severity-bar" aria-hidden="true"></div>
      <div class="control-block">
        <div class="switch-row">
          <span class="control-title">Show findings on graph</span>
          <button id="findings-toggle" class="switch" type="button" role="switch" aria-checked="true" aria-label="Show findings on graph"><span></span></button>
        </div>
        <div id="severity-chips" class="sev-chips" role="group" aria-label="Finding severity filters"></div>
        <p class="control-note">Filters apply to the graph. The inspector always lists every finding.</p>
      </div>
      <div class="legend">
        <span><i class="legend-swatch host"></i>Host</span>
        <span><i class="legend-swatch port"></i>Port</span>
        <span><i class="legend-swatch finding"></i>Finding</span>
      </div>
    </section>
    <section class="card scope-card">
      <div class="section-head"><p class="eyebrow">Scope</p><span id="scope-count" class="count-tag"></span></div>
      <div id="scope-list" class="scope-list"></div>
    </section>
    <p class="sidebar-foot">Everything is embedded in this file. No network requests.</p>
  </aside>
  <section class="graph-wrap" id="graph-stage" aria-label="Attack surface graph">
    <div class="graph-toolbar">
      <div id="graph-caption" class="graph-caption"></div>
      <div class="graph-actions">
        <button class="icon-btn" id="zoom-out" type="button" aria-label="Zoom out" title="Zoom out">−</button>
        <button class="icon-btn" id="zoom-in" type="button" aria-label="Zoom in" title="Zoom in">+</button>
        <button class="text-btn" id="fit-view" type="button" title="Fit graph to view">Fit</button>
      </div>
    </div>
    <svg id="graph" role="application" aria-label="Interactive host, port and finding graph" tabindex="-1"><g id="viewport"></g></svg>
    <div id="graph-empty" class="graph-empty" hidden>
      <div class="empty-icon">◌</div>
      <h2>No hosts in this scan</h2>
      <p>Racon had nothing to graph. Check the scan file or parse warnings.</p>
    </div>
    <div class="graph-hint">Drag to pan <span>·</span> scroll to zoom <span>·</span> click any node to inspect</div>
  </section>
  <aside class="inspector" id="inspector" aria-label="Details inspector" tabindex="0"></aside>
</main>
<script id="racon-data" type="application/json">%%PAYLOAD%%</script>
<script>%%SCRIPT%%</script>
</body>
</html>
"""


_SCRIPT = r"""
(function () {
  "use strict";

  var DATA;
  try {
    DATA = JSON.parse(document.getElementById("racon-data").textContent);
  } catch (err) {
    document.body.textContent = "Could not parse the embedded report data.";
    return;
  }

  var NS = "http://www.w3.org/2000/svg";
  var SEVERITIES = ["high", "medium", "low", "info"];
  var SEV_RANK = { high: 0, medium: 1, low: 2, info: 3 };
  var CONF_RANK = { confirmed: 0, likely: 1, version_match: 2 };

  function $(selector, root) { return (root || document).querySelector(selector); }
  function $$(selector, root) { return Array.prototype.slice.call((root || document).querySelectorAll(selector)); }
  function escapeHtml(value) {
    return String(value === null || value === undefined ? "" : value).replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }
  function svgEl(tag, attrs) {
    var element = document.createElementNS(NS, tag);
    var source = attrs || {};
    Object.keys(source).forEach(function (key) {
      if (source[key] !== null && source[key] !== undefined) element.setAttribute(key, String(source[key]));
    });
    return element;
  }
  function truncate(value, maxLength) {
    var chars = Array.from(String(value === null || value === undefined ? "" : value));
    if (chars.length <= maxLength) return chars.join("");
    return chars.slice(0, maxLength - 1).join("") + "…";
  }
  function severity(value) { return SEVERITIES.indexOf(value) >= 0 ? value : "info"; }
  function pretty(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/_/g, " ")
      .replace(/\b\w/g, function (ch) { return ch.toUpperCase(); });
  }
  function fmtTime(value) {
    return value ? String(value).replace("T", " ").replace("Z", " UTC") : "unknown";
  }
  function plural(count, word) { return String(count) + " " + word + (count === 1 ? "" : "s"); }
  function sortFindings(items) {
    return items.slice().sort(function (a, b) {
      return (SEV_RANK[severity(a.severity)] - SEV_RANK[severity(b.severity)]) ||
        ((CONF_RANK[a.confidence] === undefined ? 9 : CONF_RANK[a.confidence]) - (CONF_RANK[b.confidence] === undefined ? 9 : CONF_RANK[b.confidence])) ||
        String(a.title || "").localeCompare(String(b.title || ""));
    });
  }

  var sourceHosts = Array.isArray(DATA.hosts) ? DATA.hosts : [];
  var hosts = sourceHosts.map(function (raw, hi) {
    var host = Object.assign({}, raw, { _id: "h:" + hi, _index: hi });
    var services = Array.isArray(raw.services) ? raw.services : [];
    host._services = services.map(function (svc, si) {
      return Object.assign({}, svc, { _id: "s:" + hi + ":" + si, _findings: [] });
    }).sort(function (a, b) {
      return (Number(a.port) - Number(b.port)) || String(a.protocol || "").localeCompare(String(b.protocol || ""));
    });
    host._findings = [];
    host._services.forEach(function (svc) { svc._host = host; });
    return host;
  });
  var findings = (Array.isArray(DATA.findings) ? DATA.findings : []).map(function (raw, fi) {
    return Object.assign({}, raw, { _id: "f:" + fi, _index: fi, _attached: false });
  });
  var warnings = Array.isArray(DATA.warnings) ? DATA.warnings : [];
  var scan = DATA.scan || {};

  hosts.forEach(function (host) {
    host._services.forEach(function (svc) {
      var attached = findings.filter(function (f) {
        return !f._attached && f.host === host.address && f.port === svc.port &&
          String(f.protocol || "").toLowerCase() === String(svc.protocol || "").toLowerCase();
      });
      attached.forEach(function (f) { f._attached = true; f._service = svc; f._host = host; });
      svc._findings = attached;
    });
    host._findings = findings.filter(function (f) { return !f._attached && f.host === host.address; });
    host._findings.forEach(function (f) { f._host = host; });
  });

  findings.forEach(function (f) {
    f._search = [f.title, f.id, f.host, f.category, f.severity, f.confidence, f.service]
      .concat(Array.isArray(f.cve) ? f.cve : [])
      .concat((Array.isArray(f.evidence) ? f.evidence : []).reduce(function (acc, ev) { return acc.concat([ev.source, ev.excerpt]); }, []))
      .join(" ").toLowerCase();
  });
  hosts.forEach(function (host) {
    host._services.forEach(function (svc) {
      var parts = [svc.port, svc.protocol, svc.name, svc.product, svc.version, svc.extrainfo, svc.tunnel]
        .concat(Array.isArray(svc.cpes) ? svc.cpes : [])
        .concat((Array.isArray(svc.scripts) ? svc.scripts : []).reduce(function (acc, script) { return acc.concat([script.id, script.output]); }, []))
        .concat(svc._findings.map(function (f) { return f._search; }));
      svc._search = parts.join(" ").toLowerCase();
    });
    host._search = [host.address, host.status]
      .concat(Array.isArray(host.hostnames) ? host.hostnames : [])
      .concat(Array.isArray(host.os_matches) ? host.os_matches : [])
      .concat((Array.isArray(host.addresses) ? host.addresses : []).reduce(function (acc, a) { return acc.concat([a.addr, a.addrtype, a.vendor]); }, []))
      .concat(host._services.map(function (svc) { return svc._search; }))
      .concat(host._findings.map(function (f) { return f._search; }))
      .concat((Array.isArray(host.scripts) ? host.scripts : []).reduce(function (acc, script) { return acc.concat([script.id, script.output]); }, []))
      .join(" ").toLowerCase();
  });

  var counts = {
    hosts: hosts.length,
    services: hosts.reduce(function (n, h) { return n + h._services.length; }, 0),
    findings: findings.length,
    warnings: warnings.length
  };
  var severityTotals = { high: 0, medium: 0, low: 0, info: 0 };
  findings.forEach(function (f) { severityTotals[severity(f.severity)] += 1; });

  var notableActive = ["high", "medium", "low"].filter(function (s) { return severityTotals[s] > 0; });
  var initialSeverities;
  if (counts.findings === 0) initialSeverities = [];
  else if (counts.findings <= 10) initialSeverities = SEVERITIES.filter(function (s) { return severityTotals[s] > 0; });
  else if (notableActive.length) initialSeverities = notableActive;
  else initialSeverities = ["info"];

  var state = {
    selected: null,
    showFindings: counts.findings > 0,
    severities: new Set(initialSeverities),
    query: "",
    view: { x: 0, y: 0, k: 1 }
  };

  var positions = new Map();
  var edgesGroup = null;
  var nodesGroup = null;
  var dragState = null;
  var searchInput = $("#search");
  var searchCount = $("#search-count");
  var sidebar = $(".sidebar");
  var scopeList = $("#scope-list");
  var inspector = $("#inspector");
  var graphStage = $("#graph-stage");
  var graphSvg = $("#graph");
  var viewport = $("#viewport");
  var graphEmpty = $("#graph-empty");
  var graphToolbar = $(".graph-toolbar");
  var graphHint = $(".graph-hint");
  var graphCaption = $("#graph-caption");
  var findingsToggle = $("#findings-toggle");
  var themeToggle = $("#theme-toggle");
  var themeLabel = $("#theme-label");

  function currentTheme() {
    return document.documentElement.dataset.theme === "light" ? "light" : "dark";
  }
  function updateThemeToggle() {
    var next = currentTheme() === "dark" ? "light" : "dark";
    var action = "Switch to " + next + " mode";
    themeToggle.setAttribute("aria-label", action);
    themeToggle.title = action;
    if (themeLabel) themeLabel.textContent = next === "light" ? "Light" : "Dark";
  }
  function setTheme(theme) {
    document.documentElement.dataset.theme = theme === "light" ? "light" : "dark";
    try { localStorage.setItem("racon-theme", document.documentElement.dataset.theme); } catch (err) { /* storage unavailable */ }
    updateThemeToggle();
  }
  updateThemeToggle();

  function svcVersion(svc) {
    return [svc.product, svc.version, svc.extrainfo].filter(Boolean).join(" ");
  }
  function topSeverity(items) {
    var best = null;
    items.forEach(function (f) {
      var s = severity(f.severity);
      if (best === null || SEV_RANK[s] < SEV_RANK[best]) best = s;
    });
    return best;
  }
  function severityCounts(items) {
    var out = { high: 0, medium: 0, low: 0, info: 0 };
    items.forEach(function (f) { out[severity(f.severity)] += 1; });
    return out;
  }
  function severitySummary(items) {
    var c = severityCounts(items);
    return SEVERITIES.filter(function (s) { return c[s] > 0; }).map(function (s) {
      return '<span class="pill sev-pill ' + s + '">' + escapeHtml(pretty(s)) + " <strong>" + c[s] + "</strong></span>";
    }).join("");
  }
  function severityPill(value) {
    var s = severity(value);
    return '<span class="pill sev-pill ' + s + '">' + escapeHtml(pretty(s)) + "</span>";
  }
  function findHostByAddress(address) {
    for (var i = 0; i < hosts.length; i += 1) if (hosts[i].address === address) return hosts[i];
    return null;
  }
  function findingTarget(f) {
    if (f._service) return f._service._id;
    if (f._host) return f._host._id;
    return null;
  }
  function findingWhere(f) {
    if (f._service) return String(f.port) + "/" + String(f.protocol || "") + " · " + String(f.service || "unknown");
    if (f._host) return "host-level";
    return String(f.host || "unknown");
  }
  function artifactHref(path) {
    return String(path).split("/").map(encodeURIComponent).join("/");
  }
  function warningHtml(w) {
    var where = w.host || "unknown";
    if (w.port !== null && w.port !== undefined) where += ":" + w.port + (w.protocol ? "/" + w.protocol : "");
    return '<div class="warning-item"><div class="warning-top"><code>' + escapeHtml(w.check || "warning") +
      "</code><span>" + escapeHtml(where) + '</span></div><div class="warning-msg">' + escapeHtml(w.message || "") + "</div></div>";
  }
  function nseBlock(script) {
    return '<details class="nse-block"><summary><code>' + escapeHtml(script.id || "script") +
      '</code><span class="fold-hint">raw output</span></summary><pre class="raw">' + escapeHtml(script.output || "") + "</pre></details>";
  }
  function fact(label, valueHtml, wide) {
    return '<div class="fact' + (wide ? " wide" : "") + '"><dt>' + escapeHtml(label) + "</dt><dd>" + valueHtml + "</dd></div>";
  }

  function findingCard(f) {
    var s = severity(f.severity);
    var cves = (Array.isArray(f.cve) ? f.cve : []).map(function (cve) { return '<span class="cve">' + escapeHtml(cve) + "</span>"; }).join("");
    var evidenceList = Array.isArray(f.evidence) ? f.evidence : [];
    var evidenceHtml = evidenceList.map(function (ev) {
      var artifact = ev.artifact ? '<a class="artifact-link" href="' + escapeHtml(artifactHref(ev.artifact)) + '" target="_blank" rel="noopener noreferrer">open artifact ↗</a>' : "";
      return '<div class="evidence-item"><div class="evidence-head"><span class="ev-source">' + escapeHtml(ev.source || "evidence") + "</span>" + artifact +
        '</div><pre class="ev-excerpt">' + escapeHtml(ev.excerpt || "(no excerpt)") + "</pre></div>";
    }).join("");
    var steps = Array.isArray(f.next_steps) ? f.next_steps : [];
    var nextHtml = steps.length ? '<div class="next-steps"><div class="mini-label">Next steps</div><ul>' + steps.map(function (step) { return "<li>" + escapeHtml(step) + "</li>"; }).join("") + "</ul></div>" : "";
    return '<article class="finding-card sev-' + s + '">' +
      '<div class="finding-top">' + severityPill(f.severity) +
      '<span class="pill ghost">' + escapeHtml(pretty(f.confidence || "unknown")) + "</span>" +
      '<span class="pill ghost">' + escapeHtml(pretty(f.category || "info")) + "</span>" +
      '<span class="finding-id" title="' + escapeHtml(f.id) + '">' + escapeHtml(f.id) + "</span></div>" +
      "<h4>" + escapeHtml(f.title) + "</h4>" +
      (cves ? '<div class="cve-row">' + cves + "</div>" : "") +
      (evidenceHtml || '<p class="empty-note">No evidence recorded.</p>') + nextHtml + "</article>";
  }

  function overviewButton() {
    return '<button type="button" class="back-link" data-select-node="">← Overview</button>';
  }

  function overviewHtml() {
    var sorted = sortFindings(findings);
    var top = sorted.slice(0, 8);
    var topHtml = top.length ? top.map(function (f) {
      var target = findingTarget(f);
      var inner = '<span class="sev-dot ' + severity(f.severity) + '"></span><span class="tf-title">' + escapeHtml(f.title) +
        '</span><span class="tf-target">' + escapeHtml(findingWhere(f)) + "</span>";
      return target ?
        '<button type="button" class="top-finding" data-select-node="' + escapeHtml(target) + '" title="' + escapeHtml(f.title) + '">' + inner + "</button>" :
        '<div class="top-finding static">' + inner + "</div>";
    }).join("") : '<p class="empty-note">No findings were recorded.</p>';
    if (sorted.length > top.length) topHtml += '<p class="empty-note">Showing the first ' + top.length + " of " + sorted.length + " findings.</p>";

    var warningHtmlAll = warnings.length ? warnings.map(warningHtml).join("") : '<p class="empty-note">No runtime warnings.</p>';
    var parseWarnings = Array.isArray(scan.parse_warnings) ? scan.parse_warnings : [];
    var parseHtml = parseWarnings.length ? '<div class="subhead">Parse warnings</div><ul class="simple-list">' + parseWarnings.map(function (w) { return "<li>" + escapeHtml(w) + "</li>"; }).join("") + "</ul>" : "";
    var source = scan.source ? escapeHtml(scan.source) : "—";
    var args = scan.args ? "<code>" + escapeHtml(scan.args) + "</code>" : "—";
    var scanner = scan.scanner_version ? escapeHtml(scan.scanner_version) : "—";
    var started = scan.started ? escapeHtml(scan.started) : "—";
    var finished = scan.finished ? escapeHtml(scan.finished) : "—";
    var tool = DATA.tool && DATA.tool.version ? "Racon " + escapeHtml(DATA.tool.version) : "Racon";
    var metas =
      fact("Source", source, true) +
      fact("Nmap arguments", args, true) +
      fact("Nmap version", scanner) +
      fact("Report generated", escapeHtml(fmtTime(DATA.generated_at))) +
      fact("Scan started", started) +
      fact("Scan finished", finished);
    return '<div class="overview">' +
      '<p class="eyebrow">Overview</p><h1>Attack surface</h1>' +
      '<p class="lede">Click a host or port in the graph to inspect its services, findings, credentials, CVEs and raw NSE output.' +
      (counts.hosts ? "" : " There are no hosts to inspect yet.") + "</p>" +
      '<div class="callout">Everything in <code>findings.json</code> and the Markdown report is available here: ' + plural(counts.findings, "finding") +
      ", " + plural(counts.warnings, "warning") + ", plus every host, port, NSE script and artifact link. Artifacts open relative to this report.</div>" +
      '<section class="detail-section"><div class="section-head"><h3>Top findings</h3><span class="count-tag">' + counts.findings + "</span></div>" +
      '<div class="top-findings">' + topHtml + "</div></section>" +
      '<section class="detail-section"><div class="section-head"><h3>Warnings</h3><span class="count-tag">' + counts.warnings +
      "</span></div>" + warningHtmlAll + parseHtml + "</section>" +
      '<section class="detail-section"><div class="section-head"><h3>Scan metadata</h3></div><div class="facts">' + metas + "</div>" +
      "</section></div>";
  }

  function hostHtml(host) {
    var allFindings = host._findings.concat.apply(host._findings, host._services.map(function (svc) { return svc._findings; }));
    var hostWarnings = warnings.filter(function (w) { return w.host === host.address; });
    var display = (host.hostnames && host.hostnames.length) ? host.hostnames[0] : host.address;
    var addresses = Array.isArray(host.addresses) ? host.addresses : [];
    var addrRows = addresses.length ? addresses.map(function (a) {
      return '<div class="kv-row"><span class="mono">' + escapeHtml(a.addr) + '</span><span class="muted">' + escapeHtml(a.addrtype || "") +
        (a.vendor ? " · " + escapeHtml(a.vendor) : "") + "</span></div>";
    }).join("") : '<p class="empty-note">No address details.</p>';
    var hostnameChips = (host.hostnames || []).map(function (h) { return '<span class="code-chip">' + escapeHtml(h) + "</span>"; }).join("");
    var osChips = (host.os_matches || []).map(function (o) { return '<span class="code-chip">' + escapeHtml(o) + "</span>"; }).join("");
    var servicesHtml = host._services.length ? host._services.map(function (svc) {
      var top = topSeverity(svc._findings);
      return '<button type="button" class="service-row" data-select-node="' + escapeHtml(svc._id) + '" title="Open ' + escapeHtml(String(svc.port) + "/" + String(svc.protocol)) + '">' +
        '<span class="service-port">' + escapeHtml(String(svc.port)) + "<small>/" + escapeHtml(svc.protocol || "") + "</small></span>" +
        '<span class="service-main"><span class="service-name">' + escapeHtml(svc.name || "unknown") + '</span><span class="service-ver">' + escapeHtml(svcVersion(svc) || "No version fingerprint") + "</span></span>" +
        '<span class="service-side">' + (svc._findings.length ? '<span class="count-tag">' + svc._findings.length + "</span>" : "") +
        '<span class="sev-dot ' + (top || "none") + '"></span></span></button>';
    }).join("") : '<p class="empty-note">No open services.</p>';
    var hostScripts = Array.isArray(host.scripts) ? host.scripts : [];
    var hostScriptsHtml = hostScripts.length ? '<section class="detail-section"><div class="section-head"><h3>Host NSE scripts</h3><span class="count-tag">' + hostScripts.length + "</span></div>" +
      hostScripts.map(nseBlock).join("") + "</section>" : "";
    var hostFindingsHtml = host._findings.length ? '<section class="detail-section"><div class="section-head"><h3>Host-level findings</h3><span class="count-tag">' + host._findings.length + "</span></div>" +
      sortFindings(host._findings).map(findingCard).join("") + "</section>" : "";
    var hostWarningsHtml = hostWarnings.length ? '<section class="detail-section"><div class="section-head"><h3>Warnings</h3><span class="count-tag">' + hostWarnings.length + "</span></div>" +
      hostWarnings.map(warningHtml).join("") + "</section>" : "";
    return '<div class="detail-nav">' + overviewButton() + '</div>' +
      '<p class="eyebrow">HOST</p>' +
      '<div class="host-heading-row"><h1 class="detail-title">' + escapeHtml(display) + '</h1><span class="host-addr">' + escapeHtml(host.address) + "</span></div>" +
      '<div class="badge-row"><span class="pill ghost">' + escapeHtml(host.status || "unknown") + ' status</span>' +
      '<span class="pill ghost">' + plural(host._services.length, "port") + '</span><span class="pill ghost">' + plural(allFindings.length, "finding") + "</span></div>" +
      (hostnameChips ? '<div class="chips">' + hostnameChips + "</div>" : "") +
      '<section class="detail-section"><div class="section-head"><h3>Services</h3><span class="count-tag">' + host._services.length + "</span></div>" +
      '<div class="service-list">' + servicesHtml + "</div></section>" +
      (allFindings.length ? '<section class="detail-section"><div class="section-head"><h3>Findings by severity</h3></div><div class="badge-row">' + severitySummary(allFindings) + "</div></section>" : "") +
      '<section class="detail-section"><div class="section-head"><h3>Addresses</h3></div><div class="kv-list">' + addrRows + "</div></section>" +
      (osChips ? '<section class="detail-section"><div class="section-head"><h3>OS matches</h3></div><div class="chips">' + osChips + "</div></section>" : "") +
      hostScriptsHtml + hostFindingsHtml + hostWarningsHtml;
  }

  function serviceHtml(host, svc) {
    var fs = sortFindings(svc._findings);
    var warningsForSvc = warnings.filter(function (w) {
      return w.host === host.address && w.port === svc.port && String(w.protocol || "").toLowerCase() === String(svc.protocol || "").toLowerCase();
    });
    var version = svcVersion(svc);
    var cpeChips = (Array.isArray(svc.cpes) ? svc.cpes : []).map(function (c) { return '<span class="code-chip">' + escapeHtml(c) + "</span>"; }).join("");
    var cves = [];
    fs.forEach(function (f) { (Array.isArray(f.cve) ? f.cve : []).forEach(function (c) { if (cves.indexOf(c) < 0) cves.push(c); }); });
    var facts = fact("Port", "<code>" + escapeHtml(String(svc.port) + "/" + String(svc.protocol || "")) + "</code>") +
      fact("Service", escapeHtml(svc.name || "unknown")) +
      (svc.product ? fact("Product", escapeHtml(svc.product)) : "") +
      (svc.version ? fact("Version", escapeHtml(svc.version)) : "") +
      (svc.extrainfo ? fact("Extra info", escapeHtml(svc.extrainfo)) : "") +
      (svc.tunnel ? fact("Tunnel", escapeHtml(svc.tunnel)) : "");
    var scripts = Array.isArray(svc.scripts) ? svc.scripts : [];
    var scriptsHtml = scripts.length ? '<section class="detail-section"><div class="section-head"><h3>NSE scripts</h3><span class="count-tag">' + scripts.length + '</span></div><div class="section-meta">' + scripts.map(nseBlock).join("") + "</div></section>" : "";
    var warningsHtml = warningsForSvc.length ? '<section class="detail-section"><div class="section-head"><h3>Warnings</h3><span class="count-tag">' + warningsForSvc.length + '</span></div>' + warningsForSvc.map(warningHtml).join("") + "</section>" : "";
    var cvesHtml = cves.length ? '<div class="cve-row">' + cves.map(function (c) { return '<span class="cve">' + escapeHtml(c) + "</span>"; }).join("") + "</div>" : "";
    return '<div class="detail-nav">' + overviewButton() +
      '<span class="crumb-sep">/</span><button type="button" class="crumb" data-select-node="' + escapeHtml(host._id) + '">' + escapeHtml(host.address) + "</button></div>" +
      '<p class="eyebrow">SERVICE</p>' +
      '<div class="service-hero"><div class="port-big">' + escapeHtml(String(svc.port)) + "<small>/" + escapeHtml(svc.protocol || "") + '</small></div><div><h1>' +
      escapeHtml(svc.name || "unknown") + '</h1><p class="service-version">' + escapeHtml(version || "No version fingerprint") + "</p></div></div>" +
      '<div class="facts">' + facts + "</div>" + (cpeChips ? '<div class="chips">' + cpeChips + "</div>" : "") + cvesHtml +
      '<section class="detail-section"><div class="section-head"><h3>Findings</h3><span class="count-tag">' + fs.length + "</span></div>" +
      (fs.length ? '<div class="badge-row">' + severitySummary(fs) + "</div>" + fs.map(findingCard).join("") : '<p class="empty-note">No findings recorded for this service.</p>') + "</section>" +
      scriptsHtml + warningsHtml;
  }

  function findingHtml(f) {
    var crumbs = overviewButton();
    if (f._host) crumbs += '<span class="crumb-sep">/</span><button type="button" class="crumb" data-select-node="' + escapeHtml(f._host._id) + '">' + escapeHtml(f._host.address) + "</button>";
    if (f._service) crumbs += '<span class="crumb-sep">/</span><button type="button" class="crumb" data-select-node="' + escapeHtml(f._service._id) + '">' + escapeHtml(String(f.port) + "/" + String(f.protocol || "") + " · " + String(f.service || "unknown")) + "</button>";
    return '<div class="detail-nav">' + crumbs + '</div><p class="eyebrow">FINDING</p>' + findingCard(f);
  }

  function renderInspector() {
    var html;
    if (state.selected && positions.has(state.selected)) {
      var pos = positions.get(state.selected);
      if (pos.kind === "host") html = hostHtml(pos.host);
      else if (pos.kind === "service") html = serviceHtml(pos.host, pos.svc);
      else html = findingHtml(pos.finding);
    } else {
      html = overviewHtml();
    }
    inspector.innerHTML = '<div class="inspector-inner">' + html + "</div>";
    inspector.scrollTop = 0;
  }

  function computeLayout() {
    positions.clear();
    if (!hosts.length) return;
    var cols = Math.max(1, Math.ceil(Math.sqrt(hosts.length)));
    var rows = Math.ceil(hosts.length / cols);
    var gapX = 760;
    var gapY = 680;
    hosts.forEach(function (host, hi) {
      var col = hi % cols;
      var row = Math.floor(hi / cols);
      var cx = (col - (cols - 1) / 2) * gapX;
      var cy = (row - (rows - 1) / 2) * gapY;
      positions.set(host._id, { kind: "host", x: cx, y: cy, host: host, search: host._search });
      var services = host._services;
      var n = services.length;
      var ringX = n <= 4 ? 220 : Math.min(390, 150 + n * 20);
      var ringY = n <= 4 ? 172 : Math.min(340, 130 + n * 16);
      services.forEach(function (svc, si) {
        var angle;
        if (n === 1) angle = 0;
        else if (n === 2) angle = si === 0 ? Math.PI : 0;
        else angle = -Math.PI / 2 + (si * 2 * Math.PI / n);
        positions.set(svc._id, { kind: "service", x: cx + Math.cos(angle) * ringX, y: cy + Math.sin(angle) * ringY, host: host, svc: svc, search: svc._search });
      });
      services.forEach(function (svc) {
        var p = positions.get(svc._id);
        var ordered = sortFindings(svc._findings);
        var dx = p.x - cx;
        var dy = p.y - cy;
        var horizontal = Math.abs(dx) >= Math.abs(dy);
        var signX = dx >= 0 ? 1 : -1;
        var signY = dy >= 0 ? 1 : -1;
        ordered.forEach(function (f, k) {
          var fx;
          var fy;
          if (horizontal) {
            fx = p.x + signX * 210;
            fy = p.y + (k - (ordered.length - 1) / 2) * 54;
          } else {
            fx = p.x;
            fy = p.y + signY * (112 + k * 54);
          }
          positions.set(f._id, { kind: "finding", x: fx, y: fy, host: host, svc: svc, finding: f, search: f._search });
        });
      });
    });
  }

  function edgeEl(fromId, toId, kind) {
    var a = positions.get(fromId);
    var b = positions.get(toId);
    if (!a || !b) return null;
    var path = svgEl("path", {
      "class": "edge" + (kind === "finding" ? " finding-edge" : ""),
      d: "M " + a.x.toFixed(1) + " " + a.y.toFixed(1) + " L " + b.x.toFixed(1) + " " + b.y.toFixed(1)
    });
    path.dataset.from = fromId;
    path.dataset.to = toId;
    return path;
  }

  function titleElement(text) {
    var title = svgEl("title");
    title.textContent = text;
    return title;
  }

  function hostNode(host) {
    var p = positions.get(host._id);
    var display = (host.hostnames && host.hostnames.length) ? host.hostnames[0] : host.address;
    var sub = (host.hostnames && host.hostnames.length) ? host.address : "";
    var g = svgEl("g", {
      "class": "node node-host",
      transform: "translate(" + p.x.toFixed(1) + " " + p.y.toFixed(1) + ")",
      tabindex: "0",
      role: "button",
      "aria-label": "Host " + host.address + (host.hostnames && host.hostnames.length ? " (" + host.hostnames.join(", ") + ")" : "") + ", " + plural(host._services.length, "port")
    });
    g.dataset.nodeId = host._id;
    g.dataset.kind = "host";
    g.appendChild(titleElement("Host " + host.address + (host.hostnames && host.hostnames.length ? " · " + host.hostnames.join(", ") : "") + " · " + plural(host._services.length, "port")));
    g.appendChild(svgEl("circle", { "class": "host-halo", r: 58 }));
    g.appendChild(svgEl("circle", { "class": "host-disc", r: 36 }));
    g.appendChild(svgEl("circle", { "class": "host-ring", r: 38 }));
    g.appendChild(svgEl("path", { "class": "host-icon", d: "M -8 -12 L 0 -16 L 8 -12 M -8 -12 L 0 -8 L 8 -12 M -8 -12 L -8 -3 M 8 -12 L 8 -3 M 0 -8 L 0 0 M -8 -3 L 0 1 L 8 -3 M -8 -3 L 0 1 L 0 10 M 8 -3 L 0 1" }));
    [[0, -8], [-8, -3], [8, -3], [0, 1]].forEach(function (point) {
      g.appendChild(svgEl("circle", { "class": "host-icon-node", cx: point[0], cy: point[1], r: 2.2 }));
    });
    var main = svgEl("text", { "class": "node-label", x: 0, y: 61 });
    main.textContent = truncate(display, 26);
    g.appendChild(main);
    if (sub) {
      var secondary = svgEl("text", { "class": "node-sublabel", x: 0, y: 75 });
      secondary.textContent = sub;
      g.appendChild(secondary);
    }
    if (host._services.length) {
      g.appendChild(svgEl("circle", { "class": "node-badge", cx: 34, cy: -31, r: 11 }));
      var badge = svgEl("text", { "class": "node-badge-text", x: 34, y: -31 });
      badge.textContent = host._services.length > 99 ? "99+" : String(host._services.length);
      g.appendChild(badge);
    }
    return g;
  }

  function portNode(svc) {
    var p = positions.get(svc._id);
    var top = topSeverity(svc._findings);
    var count = svc._findings.length;
    var g = svgEl("g", {
      "class": "node port-node" + (top ? " top-" + top : ""),
      transform: "translate(" + p.x.toFixed(1) + " " + p.y.toFixed(1) + ")",
      tabindex: "0",
      role: "button",
      "aria-label": String(svc.port) + " " + String(svc.protocol || "") + " " + String(svc.name || "unknown service") + ", " + plural(count, "finding")
    });
    g.dataset.nodeId = svc._id;
    g.dataset.kind = "service";
    if (top) g.dataset.top = top;
    g.appendChild(titleElement(String(svc.port) + "/" + String(svc.protocol || "") + " · " + String(svc.name || "unknown") + (svcVersion(svc) ? " · " + svcVersion(svc) : "") + " · " + plural(count, "finding")));
    g.appendChild(svgEl("rect", { "class": "port-box", x: -56, y: -26, width: 112, height: 52, rx: 17 }));
    var portText = svgEl("text", { "class": "port-text", x: 0, y: -3 });
    portText.textContent = String(svc.port) + "/" + String(svc.protocol || "");
    g.appendChild(portText);
    var nameText = svgEl("text", { "class": "port-name", x: 0, y: 15 });
    nameText.textContent = truncate(svc.name || "unknown", 18);
    g.appendChild(nameText);
    if (count) {
      var badge = svgEl("g", { "class": "port-badge " + top });
      badge.appendChild(svgEl("circle", { cx: 49, cy: -23, r: 10 }));
      var badgeText = svgEl("text", { "class": "port-badge-text", x: 49, y: -23 });
      badgeText.textContent = count > 99 ? "99+" : String(count);
      badge.appendChild(badgeText);
      g.appendChild(badge);
    }
    return g;
  }

  function findingNode(f) {
    var p = positions.get(f._id);
    var s = severity(f.severity);
    var g = svgEl("g", {
      "class": "node finding-node " + s,
      transform: "translate(" + p.x.toFixed(1) + " " + p.y.toFixed(1) + ")",
      tabindex: "0",
      role: "button",
      "aria-label": "Finding, " + s + ", " + String(f.title || "")
    });
    g.dataset.nodeId = f._id;
    g.dataset.kind = "finding";
    g.appendChild(titleElement(String(f.title || "finding") + "\n" + s + " · " + String(f.confidence || "")));
    g.appendChild(svgEl("rect", { "class": "finding-box", x: -126, y: -22, width: 252, height: 44, rx: 12 }));
    g.appendChild(svgEl("rect", { "class": "finding-bar", x: -126, y: -22, width: 5, height: 44, rx: 2 }));
    var kind = svgEl("text", { "class": "finding-kind", x: -111, y: -5 });
    kind.textContent = s.toUpperCase() + " · " + pretty(f.category || "info").toUpperCase();
    g.appendChild(kind);
    var label = svgEl("text", { "class": "finding-label", x: -111, y: 10 });
    label.textContent = truncate(f.title || f.id || "finding", 37);
    g.appendChild(label);
    return g;
  }

  function isFindingVisible(f) {
    return state.showFindings && state.severities.has(severity(f.severity));
  }

  function ensureSelectedVisible() {
    if (!state.selected) return;
    var pos = positions.get(state.selected);
    if (!pos) { state.selected = null; return; }
    if (pos.kind === "finding" && !isFindingVisible(pos.finding)) state.selected = pos.svc._id;
  }

  function updateGraphCaption() {
    var visible = state.showFindings ? findings.filter(function (f) { return f._service && isFindingVisible(f); }).length : 0;
    graphCaption.textContent = plural(counts.hosts, "host") + " · " + plural(counts.services, "port") + " · " + plural(visible, "finding") + " shown";
  }

  function renderGraph() {
    viewport.replaceChildren();
    edgesGroup = svgEl("g", { "class": "edges" });
    nodesGroup = svgEl("g", { "class": "nodes" });
    viewport.appendChild(edgesGroup);
    viewport.appendChild(nodesGroup);
    hosts.forEach(function (host) {
      host._services.forEach(function (svc) {
        var edge = edgeEl(host._id, svc._id, "port");
        if (edge) edgesGroup.appendChild(edge);
      });
    });
    if (state.showFindings) {
      findings.forEach(function (f) {
        if (f._service && isFindingVisible(f)) {
          var edge = edgeEl(f._service._id, f._id, "finding");
          if (edge) edgesGroup.appendChild(edge);
        }
      });
    }
    hosts.forEach(function (host) {
      nodesGroup.appendChild(hostNode(host));
      host._services.forEach(function (svc) { nodesGroup.appendChild(portNode(svc)); });
    });
    if (state.showFindings) {
      findings.forEach(function (f) { if (f._service && isFindingVisible(f)) nodesGroup.appendChild(findingNode(f)); });
    }
    applyView();
    applySelectionStyles();
    applySearchStyles();
    updateGraphCaption();
    var empty = counts.hosts === 0;
    graphSvg.hidden = empty;
    graphEmpty.hidden = !empty;
    graphToolbar.hidden = empty;
    graphHint.hidden = empty;
  }

  function applyView() {
    viewport.setAttribute("transform", "translate(" + state.view.x.toFixed(2) + " " + state.view.y.toFixed(2) + ") scale(" + state.view.k.toFixed(4) + ")");
  }

  function applySelectionStyles() {
    if (!nodesGroup) return;
    $$(".node", nodesGroup).forEach(function (el) { el.classList.toggle("selected", el.dataset.nodeId === state.selected); });
    $$(".edge", edgesGroup).forEach(function (el) { el.classList.toggle("active", Boolean(state.selected) && (el.dataset.from === state.selected || el.dataset.to === state.selected)); });
  }

  function applySearchStyles() {
    var q = state.query;
    var matchCount = 0;
    if (nodesGroup) {
      $$(".node", nodesGroup).forEach(function (el) {
        var p = positions.get(el.dataset.nodeId);
        var hit = Boolean(q) && Boolean(p) && p.search.indexOf(q) >= 0;
        el.classList.toggle("dim", Boolean(q) && !hit);
        el.classList.toggle("hit", hit);
        if (hit) matchCount += 1;
      });
    }
    if (scopeList) {
      $$(".scope-host", scopeList).forEach(function (el) {
        var btn = el.querySelector("[data-node-id]");
        var p = btn ? positions.get(btn.dataset.nodeId) : null;
        el.classList.toggle("dim", Boolean(q) && (!p || p.search.indexOf(q) < 0));
      });
      $$(".scope-port", scopeList).forEach(function (el) {
        var p = positions.get(el.dataset.nodeId);
        el.classList.toggle("dim", Boolean(q) && (!p || p.search.indexOf(q) < 0));
      });
    }
    if (q) searchCount.textContent = matchCount ? String(matchCount) + " match" + (matchCount === 1 ? "" : "es") : "No matches";
    else searchCount.textContent = "";
  }

  function fitView() {
    if (!nodesGroup || !hosts.length) return;
    var boxes = $$(".node", nodesGroup);
    if (!boxes.length) return;
    var minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    boxes.forEach(function (el) {
      var p = positions.get(el.dataset.nodeId);
      if (!p) return;
      var b = el.getBBox();
      minX = Math.min(minX, p.x + b.x);
      minY = Math.min(minY, p.y + b.y);
      maxX = Math.max(maxX, p.x + b.x + b.width);
      maxY = Math.max(maxY, p.y + b.y + b.height);
    });
    if (!isFinite(minX)) return;
    var rect = graphStage.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    var padX = 66, padTop = 86, padBottom = 58;
    var availW = Math.max(100, rect.width - padX * 2);
    var availH = Math.max(100, rect.height - padTop - padBottom);
    var width = Math.max(1, maxX - minX);
    var height = Math.max(1, maxY - minY);
    var k = Math.min(1.12, Math.max(0.2, Math.min(availW / width, availH / height)));
    var cx = (minX + maxX) / 2;
    var cy = (minY + maxY) / 2;
    state.view.k = k;
    state.view.x = rect.width / 2 - cx * k;
    state.view.y = padTop + availH / 2 - cy * k;
    applyView();
  }

  function zoomAt(clientX, clientY, factor) {
    var rect = graphStage.getBoundingClientRect();
    var sx = clientX - rect.left;
    var sy = clientY - rect.top;
    var nextK = Math.min(2.8, Math.max(0.18, state.view.k * factor));
    var ratio = nextK / state.view.k;
    state.view.x = sx - (sx - state.view.x) * ratio;
    state.view.y = sy - (sy - state.view.y) * ratio;
    state.view.k = nextK;
    applyView();
  }
  function zoomCenter(factor) {
    var rect = graphStage.getBoundingClientRect();
    zoomAt(rect.left + rect.width / 2, rect.top + rect.height / 2, factor);
  }
  function centerOn(nodeId) {
    var p = positions.get(nodeId);
    if (!p) return;
    var rect = graphStage.getBoundingClientRect();
    state.view.x = rect.width / 2 - p.x * state.view.k;
    state.view.y = rect.height / 2 - p.y * state.view.k;
    applyView();
  }

  function selectNode(nodeId, opts) {
    var options = opts || {};
    var next = nodeId && positions.has(nodeId) ? nodeId : null;
    state.selected = next;
    renderInspector();
    applySelectionStyles();
    if (options.focus && next) centerOn(next);
  }

  function afterGraphFilterChange() {
    ensureSelectedVisible();
    renderGraph();
    renderInspector();
    requestAnimationFrame(fitView);
  }

  function updateFilterUI() {
    findingsToggle.classList.toggle("on", state.showFindings);
    findingsToggle.setAttribute("aria-checked", state.showFindings ? "true" : "false");
    $$(".sev-chip", sidebar).forEach(function (button) {
      var active = state.severities.has(button.dataset.severity);
      button.classList.toggle("active", active);
      button.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  function buildSeverityChips() {
    var container = $("#severity-chips");
    container.innerHTML = SEVERITIES.map(function (s) {
      return '<button type="button" class="chip sev-chip" data-severity="' + s + '" aria-pressed="false" title="Toggle ' + s + ' findings on the graph"><span class="sev-dot ' + s + '"></span>' +
        escapeHtml(pretty(s)) + '<span class="chip-count">' + severityTotals[s] + "</span></button>";
    }).join("");
    $$(".sev-chip", container).forEach(function (button) {
      button.addEventListener("click", function () {
        var value = button.dataset.severity;
        if (state.severities.has(value)) state.severities.delete(value);
        else state.severities.add(value);
        updateFilterUI();
        afterGraphFilterChange();
      });
    });
  }

  function buildScope() {
    if (!hosts.length) {
      scopeList.innerHTML = '<p class="empty-note">No hosts in this scan.</p>';
      return;
    }
    scopeList.innerHTML = hosts.map(function (host) {
      var sub = host.hostnames && host.hostnames.length ? '<span class="scope-sub">' + escapeHtml(host.hostnames.join(", ")) + "</span>" : "";
      var ports = host._services.length ? host._services.map(function (svc) {
        var top = topSeverity(svc._findings);
        return '<button type="button" class="scope-port" data-node-id="' + escapeHtml(svc._id) + '" title="' + escapeHtml(String(svc.port) + "/" + String(svc.protocol || "") + " · " + String(svc.name || "unknown")) + '">' +
          '<span class="port-tag">' + escapeHtml(String(svc.port) + "/" + String(svc.protocol || "")) + '</span><span class="port-name">' + escapeHtml(svc.name || "unknown") + "</span>" +
          (svc._findings.length ? '<span class="scope-count">' + svc._findings.length + "</span>" : "") + '<span class="sev-dot ' + (top || "none") + '"></span></button>';
      }).join("") : '<div class="scope-empty">No open services</div>';
      return '<div class="scope-host"><button type="button" class="scope-host-btn" data-node-id="' + escapeHtml(host._id) + '" title="' + escapeHtml(host.address + (host.hostnames && host.hostnames.length ? " · " + host.hostnames.join(", ") : "")) + '">' +
        '<span class="scope-host-line"><span class="host-pip"></span><span class="scope-addr">' + escapeHtml(host.address) + '</span><span class="scope-badge">' + host._services.length + "</span></span>" + sub + '</button><div class="scope-ports">' + ports + "</div></div>";
    }).join("");
  }

  function buildChrome() {
    $("#stat-hosts").textContent = String(counts.hosts);
    $("#stat-services").textContent = String(counts.services);
    $("#stat-findings").textContent = String(counts.findings);
    $("#stat-warnings").textContent = String(counts.warnings);
    $("#scope-count").textContent = plural(counts.hosts, "host");
    $("#tool-version").textContent = "v" + String(DATA.tool && DATA.tool.version ? DATA.tool.version : "?");
    $("#generated-at").textContent = fmtTime(DATA.generated_at);
    if (counts.findings) {
      $("#severity-bar").innerHTML = SEVERITIES.map(function (s) {
        var width = (severityTotals[s] / counts.findings) * 100;
        return '<span class="sev-seg ' + s + '" style="width:' + width.toFixed(2) + '%" title="' + escapeHtml(pretty(s) + ": " + severityTotals[s]) + '"></span>';
      }).join("");
    }
    if (!counts.findings) findingsToggle.disabled = true;
    buildSeverityChips();
    buildScope();
    updateFilterUI();
  }

  function bindEvents() {
    searchInput.addEventListener("input", function () {
      state.query = searchInput.value.trim().toLowerCase();
      applySearchStyles();
    });
    document.addEventListener("keydown", function (event) {
      if (event.key === "/" && document.activeElement !== searchInput && !event.ctrlKey && !event.metaKey && !event.altKey) {
        event.preventDefault();
        searchInput.focus();
        searchInput.select();
      } else if (event.key === "Escape") {
        if (document.activeElement === searchInput) {
          searchInput.value = "";
          state.query = "";
          applySearchStyles();
          searchInput.blur();
        } else if (state.selected) {
          selectNode(null);
        }
      }
    });
    findingsToggle.addEventListener("click", function () {
      state.showFindings = !state.showFindings && counts.findings > 0;
      updateFilterUI();
      afterGraphFilterChange();
    });
    themeToggle.addEventListener("click", function () {
      setTheme(currentTheme() === "dark" ? "light" : "dark");
    });
    $("#zoom-in").addEventListener("click", function () { zoomCenter(1.25); });
    $("#zoom-out").addEventListener("click", function () { zoomCenter(0.8); });
    $("#fit-view").addEventListener("click", fitView);

    graphSvg.addEventListener("click", function (event) {
      var node = event.target.closest("[data-node-id]");
      if (node) selectNode(node.dataset.nodeId);
      else selectNode(null);
    });
    graphSvg.addEventListener("keydown", function (event) {
      var node = event.target.closest(".node");
      if (node && (event.key === "Enter" || event.key === " ")) {
        event.preventDefault();
        selectNode(node.dataset.nodeId);
      }
    });
    graphSvg.addEventListener("wheel", function (event) {
      event.preventDefault();
      zoomAt(event.clientX, event.clientY, Math.exp(-event.deltaY * 0.0012));
    }, { passive: false });
    graphSvg.addEventListener("pointerdown", function (event) {
      if (event.button !== 0 || event.target.closest(".node")) return;
      dragState = { id: event.pointerId, x: event.clientX, y: event.clientY, vx: state.view.x, vy: state.view.y, moved: false };
      try { graphSvg.setPointerCapture(event.pointerId); } catch (err) { /* ignore */ }
      graphSvg.classList.add("dragging");
    });
    graphSvg.addEventListener("pointermove", function (event) {
      if (!dragState || event.pointerId !== dragState.id) return;
      var dx = event.clientX - dragState.x;
      var dy = event.clientY - dragState.y;
      if (Math.abs(dx) + Math.abs(dy) > 3) dragState.moved = true;
      state.view.x = dragState.vx + dx;
      state.view.y = dragState.vy + dy;
      applyView();
    });
    function finishDrag(event) {
      if (!dragState || event.pointerId !== dragState.id) return;
      var moved = dragState.moved;
      try { graphSvg.releasePointerCapture(dragState.id); } catch (err) { /* ignore */ }
      dragState = null;
      graphSvg.classList.remove("dragging");
      if (!moved && event.type === "pointerup") selectNode(null);
    }
    graphSvg.addEventListener("pointerup", finishDrag);
    graphSvg.addEventListener("pointercancel", finishDrag);

    sidebar.addEventListener("click", function (event) {
      var target = event.target.closest("[data-node-id]");
      if (target) selectNode(target.dataset.nodeId, { focus: true });
    });
    inspector.addEventListener("click", function (event) {
      var target = event.target.closest("[data-select-node]");
      if (!target) return;
      selectNode(target.dataset.selectNode || null, { focus: Boolean(target.dataset.selectNode) });
    });
    var resizeTimer = null;
    window.addEventListener("resize", function () {
      if (resizeTimer) clearTimeout(resizeTimer);
      resizeTimer = setTimeout(function () { fitView(); }, 180);
    });
  }

  computeLayout();
  buildChrome();
  bindEvents();
  renderGraph();
  renderInspector();
  requestAnimationFrame(function () { requestAnimationFrame(fitView); });
})();
"""

// netmap browser app – no build step. Fetches /api/model and draws it.
(() => {
'use strict';
const $ = s => document.querySelector(s);
const SVGNS = 'http://www.w3.org/2000/svg';
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const PALETTE = ['#D85A30', '#7F77DD', '#D4537E', '#BA7517', '#378ADD', '#639922', '#993C1D', '#534AB7', '#0F6E56', '#A32D2D'];
const DASH = { mesh: '', lan: '6 4', public: '1 5', tunnel: '10 3 2 3', frp: '10 3 2 3' };

let D = null, STATUS = null;
let nodes = {}, conts = {}, peers = [], peerish = [], netById = {}, resources = [], resById = {};
let TABS = [], TAB = {};

// ---------- model helpers ----------
function index() {
  nodes = {}; conts = {}; netById = {}; resources = []; resById = {};
  D.nodes.forEach(n => nodes[n.id] = n);
  D.containers.forEach(c => conts[c.id] = c);
  peers = D.nodes.filter(n => n.kind === 'peer' && !n.missing);
  peerish = D.nodes.filter(n => n.kind === 'peer' || n.kind === 'proxy');
  D.networks.forEach(n => { netById[n.id] = n; n.resources.forEach(r => { resources.push(r); resById[r.id] = r; }); });
}
const groupNames = () => D.groups.map(g => g.name);
const groupPeers = g => g === 'All' ? peers.map(p => p.id) : peers.filter(p => (p.groups || []).includes(g)).map(p => p.id);
const groupRes = g => resources.filter(r => (r.groups || []).includes(g));
const groupRoutes = g => D.routes.filter(r => (r.acg || []).includes(g));
const label = id => (nodes[id] || conts[id] || {}).label || id;
const parentOf = id => (nodes[id] || conts[id] || {}).in;
function within(id, cid) { let p = id, n = 0; while (p && n++ < 50) { if (p === cid) return true; p = parentOf(p); } return false; }
const bbox = id => nodes[id] || conts[id];
const portsTxt = r => (r.proto === 'all' ? 'all' : r.proto) + (r.ports ? ' ' + r.ports : '');
const ago = t => { if (!t) return ''; const s = (Date.now() - new Date(t)) / 1000; if (s < 90) return Math.round(s) + ' s ago'; if (s < 5400) return Math.round(s / 60) + ' min ago'; if (s < 129600) return Math.round(s / 3600) + ' h ago'; return Math.round(s / 86400) + ' days ago'; };

class Segs {
  constructor() { this.m = new Map(); }
  add(item, a, b, style, origin, bi) {
    if (!a || !b || a === b || !bbox(a) || !bbox(b)) return;
    const k = item + '|' + a + '|' + b + '|' + style;
    let s = this.m.get(k);
    if (!s) { s = { item, a, b, style, origins: new Set(), bi: false }; this.m.set(k, s); }
    if (origin) s.origins.add(origin);
    if (bi) s.bi = true;
  }
  list() { return [...this.m.values()]; }
}
function ruleSources(rule) { return [...new Set([...(rule.src || []).flatMap(groupPeers), ...(rule.src_peers || [])])]; }
// A rule with ports points at the box whose overlay endpoint matches (e.g. UDP 10000 -> the jitsi chip).
function ruleTargets(rule) {
  const out = [], ep = rule.dst_endpoints || {};
  const peerT = id => (ep[id] || [id]).forEach(n => out.push({ kind: 'peer', id: n }));
  const resT = r => ep[r.id] ? ep[r.id].forEach(n => out.push({ kind: 'res', res: r, node: n })) : out.push({ kind: 'res', res: r, node: r.node });
  (rule.dst || []).forEach(g => {
    groupPeers(g).forEach(id => peerT(id));
    groupRes(g).forEach(r => resT(r));
    groupRoutes(g).forEach(rt => out.push({ kind: 'route', route: rt }));
  });
  (rule.dst_peers || []).forEach(id => peerT(id));
  (rule.dst_res || []).forEach(id => resById[id] && resT(resById[id]));
  return out;
}
function addPath(S, item, src, t, bi) {
  if (t.kind === 'peer') { S.add(item, src, t.id, 'mesh', src, bi); return; }
  if (t.kind === 'res') {
    const net = netById[t.res.network]; if (!net) return;
    if (net.routers.includes(src)) { S.add(item, src, t.node, 'lan', src); return; }
    net.routers.forEach(R => { S.add(item, src, R, 'mesh', src); S.add(item, R, t.node, 'lan', src); });
    return;
  }
  if (t.kind === 'route') {
    const rt = t.route, n = nodes[src];
    if (!rt.enabled || !(rt.dist || []).some(g => g === 'All' || (n.groups || []).includes(g))) return;
    rt.peers.forEach(p => {
      if (p !== src) S.add(item, src, p, 'mesh', src);
      if (rt.exit && D.entry.internet) S.add(item, p, D.entry.internet, 'public', src);
    });
  }
}
function policySegs(S, item, p, onlySrc) {
  if (!p.enabled) return;
  p.rules.forEach(r => {
    if (!r.enabled || r.action === 'drop') return;
    ruleSources(r).forEach(s => {
      if (onlySrc && s !== onlySrc) return;
      ruleTargets(r).forEach(t => addPath(S, item, s, t, r.bidirectional));
    });
  });
}
const targetNodesOfRule = r => ruleTargets(r).map(t => t.kind === 'peer' ? t.id : t.kind === 'res' ? t.node : null).filter(Boolean);
function targetHops(t) {
  // returns [[a,b,style]...] from the proxy to the target
  const out = [], P = D.entry.proxy;
  if (!t.node) return out;
  if (t.direct) { if (P) out.push([P, t.node, 'public']); }
  else if (t.res && netById[t.network]) { netById[t.network].routers.forEach(R => { if (P) out.push([P, R, 'mesh']); out.push([R, t.node, 'lan']); }); }
  else if (nodes[t.node] && nodes[t.node].kind === 'peer') { if (P) out.push([P, t.node, 'mesh']); }
  else if (P) out.push([P, t.node, 'lan']);
  (t.then || []).forEach(x => out.push([t.node, x, 'lan']));
  return out;
}
function serviceSegs(S, item, svc, F) {
  if (!svc.private) (D.entry.public || []).forEach(h => S.add(item, h[0], h[1], h[2], '*'));
  const ME = D.entry.mesh_entry;
  if (ME) F.forEach(f => { if (!within(f, ME) && !within(ME, f)) S.add(item, f, ME, 'mesh', f); });
  if (ME && D.entry.proxy) S.add(item, ME, D.entry.proxy, 'lan', '*');
  svc.targets.forEach(t => targetHops(t).forEach(h => S.add(item, h[0], h[1], h[2], '*')));
}
function policiesOfNode(id) {
  const out = [], inn = [];
  D.policies.forEach(p => p.enabled && p.rules.forEach(r => {
    if (ruleSources(r).includes(id) && !out.includes(p)) out.push(p);
    if (targetNodesOfRule(r).includes(id) && !inn.includes(p)) inn.push(p);
  }));
  return { out, inn };
}
const servicesOfNode = id => D.services.filter(s => s.targets.some(t => t.node === id || (t.then || []).includes(id) || (t.network && netById[t.network]?.routers.includes(id))));

// ---------- tabs ----------
function buildTabs() {
  TABS = [
    { id: 'peers', label: 'Peers', items: () => peers.map(p => ({ id: p.id, label: p.label, sub: (p.ip || '') + (p.connected ? ' · online' : ' · offline' + (p.last_seen ? ' ' + ago(p.last_seen) : '')) + (p.unplaced ? ' · unplaced' : p.auto_placed ? ' · auto-placed' : '') })) },
    { id: 'groups', label: 'Groups', items: () => groupNames().map(g => ({ id: g, label: g, sub: `${groupPeers(g).length} peers · ${groupRes(g).length} resources` + (groupRoutes(g).length ? ` · ACG of ${groupRoutes(g).length} routes` : '') })) },
    { id: 'policies', label: 'Policies', items: () => D.policies.map(p => ({ id: p.id, label: p.name, sub: p.rules.map(r => [...(r.src || []), ...(r.src_peers || []).map(label)].join(',') + ' → ' + [...(r.dst || []), ...(r.dst_peers || []).map(label), ...(r.dst_res || []).map(x => resById[x]?.name)].join(',') + ' · ' + portsTxt(r)).join('; '), off: !p.enabled })) },
    { id: 'networks', label: 'Networks', items: () => D.networks.map(n => ({ id: n.id, label: n.name, sub: `${n.routers.length} routers · ${n.resources.length} resources` })) },
    { id: 'routes', label: 'Routes', items: () => D.routes.map(r => ({ id: r.id, label: r.name, sub: r.network + ' · ' + (r.dist || []).join(','), off: !r.enabled })) },
    { id: 'services', label: 'Services', items: () => D.services.map(s => ({ id: s.id, label: s.domain, sub: (s.auth === 'sso' ? 'SSO ' + (s.groups || []).join(', ') : s.auth_text) + (s.status && s.status !== 'active' ? ' · ' + s.status : ''), off: !s.enabled })) },
    { id: 'zones', label: 'DNS zones', items: () => D.zones.map(z => ({ id: z.id, label: z.name, sub: z.records.length + ' records · ' + (z.dist || []).join(','), off: !z.enabled })) },
    { id: 'physical', label: 'Physical', items: () => D.containers.filter(c => c.kind !== 'plain').map(c => ({ id: c.id, label: c.label, sub: c.kind + (c.sub ? ' · ' + c.sub : '') })) },
    { id: 'flows', label: 'Flows', items: () => D.flows.map(f => ({ id: f.name, label: f.name, sub: f.note || '' })) },
    { id: 'findings', label: 'Findings', items: () => D.findings.map((f, i) => ({ id: String(i), label: f.text, sub: f.level, level: f.level })) },
    { id: 'status', label: 'Status', items: () => (MON?.checks || []).map(c => ({ id: c.id + '|' + c.by, label: c.name, sub: checkSub(c), level: c.state, lvClass: STATE_CLASS[c.state] })) },
  ];
  TAB = Object.fromEntries(TABS.map(t => [t.id, t]));
}

// ---------- state ----------
const state = { tab: 'peers', sel: {}, q: '', detail: null };
let colorIdx = 0; const colors = {};
function colorFor(key) { if (!colors[key]) colors[key] = PALETTE[colorIdx++ % PALETTE.length]; return colors[key]; }
function toggle(tab, id, only) {
  const s = state.sel[tab]; const i = s.indexOf(id);
  if (only) state.sel[tab] = i >= 0 && s.length === 1 ? [] : [id];
  else if (i >= 0) s.splice(i, 1); else s.push(id);
  if (i < 0) colorFor(tab + ':' + id);
}
function focusPeers() {
  const F = new Set();
  state.sel.peers.forEach(id => F.add(id));
  state.sel.groups.forEach(g => groupPeers(g).forEach(id => F.add(id)));
  state.sel.physical.forEach(c => peers.forEach(p => within(p.id, c) && F.add(p.id)));
  return F;
}
const isFocusTab = t => t === 'peers' || t === 'groups' || t === 'physical';
const find = (tab, id) => tab === 'policies' ? D.policies.find(x => x.id === id) : tab === 'routes' ? D.routes.find(x => x.id === id) : tab === 'services' ? D.services.find(x => x.id === id) : tab === 'zones' ? D.zones.find(x => x.id === id) : tab === 'networks' ? netById[id] : tab === 'flows' ? D.flows.find(x => x.name === id) : null;

function relevance(tab, id, F) {
  if (!F.size || isFocusTab(tab) || tab === 'findings') return null;
  const hit = new Set(), o = find(tab, id); if (!o) return null;
  if (tab === 'policies') { if (!o.enabled) return 0; o.rules.forEach(r => { ruleSources(r).forEach(s => F.has(s) && hit.add(s)); targetNodesOfRule(r).forEach(n => F.has(n) && hit.add(n)); }); }
  if (tab === 'routes') { peers.forEach(p => F.has(p.id) && (o.dist || []).some(g => g === 'All' || (p.groups || []).includes(g)) && hit.add(p.id)); o.peers.forEach(p => F.has(p) && hit.add(p)); }
  if (tab === 'networks') { o.routers.forEach(p => F.has(p) && hit.add(p)); o.resources.forEach(r => F.has(r.node) && hit.add(r.node)); }
  if (tab === 'flows') o.segs.forEach(s => [s[0], s[1]].forEach(n => F.has(n) && hit.add(n)));
  if (tab === 'services') o.targets.forEach(t => { if (F.has(t.node)) hit.add(t.node); if (t.network) netById[t.network]?.routers.forEach(R => F.has(R) && hit.add(R)); });
  if (tab === 'zones') (o.dist || []).forEach(g => groupPeers(g).forEach(p => F.has(p) && hit.add(p)));
  return hit.size;
}

// ---------- compute ----------
function compute() {
  const S = new Segs(), hl = new Map(), F = focusPeers();
  const mark = (id, c) => { if (id && !hl.has(id)) hl.set(id, c); };
  const tab = state.tab;
  state.sel[tab].forEach(id => {
    const key = tab + ':' + id, c = colorFor(key), o = find(tab, id);
    if (tab === 'peers') { mark(id, c); D.policies.forEach(p => policySegs(S, key, p, id)); }
    if (tab === 'groups') { groupPeers(id).forEach(p => mark(p, c)); groupRes(id).forEach(r => mark(r.node, c)); groupRoutes(id).forEach(rt => rt.peers.forEach(p => mark(p, c))); }
    if (tab === 'policies' && o) { policySegs(S, key, o); o.rules.forEach(r => ruleSources(r).forEach(s => mark(s, c))); }
    if (tab === 'networks' && o) { o.routers.forEach(R => mark(R, c)); o.resources.forEach(r => { mark(r.node, c); o.routers.forEach(R => S.add(key, R, r.node, 'lan', '*')); }); }
    if (tab === 'routes' && o) {
      o.peers.forEach(p => mark(p, c));
      peers.forEach(p => { if ((o.dist || []).some(g => g === 'All' || (p.groups || []).includes(g))) { mark(p.id, c); o.peers.forEach(R => S.add(key, p.id, R, 'mesh', p.id)); } });
      if (o.exit && D.entry.internet) o.peers.forEach(R => S.add(key, R, D.entry.internet, 'public', '*'));
    }
    if (tab === 'services' && o) serviceSegs(S, key, o, F);
    if (tab === 'zones' && o) o.records.forEach(r => mark(r.node, c));
    if (tab === 'physical') { mark(id, c); D.nodes.forEach(n => within(n.id, id) && mark(n.id, c)); D.containers.forEach(x => within(x.id, id) && mark(x.id, c)); }
    if (tab === 'flows' && o) o.segs.forEach(s => S.add(key, s[0], s[1], s[2], '*'));
    if (tab === 'findings') { const f = D.findings[+id]; if (f && f.ref) { mark(f.ref, c); } }
    if (tab === 'status') { const ck = statusCheck(id); if (ck?.node) mark(ck.node, c); }
  });
  const segs = S.list();
  segs.forEach(s => { const c = colorFor(s.item); mark(s.a, c); mark(s.b, c); });
  return { segs, hl, F };
}

// ---------- static render ----------
const map = $('#map');
const el = (tag, attrs, parent) => { const e = document.createElementNS(SVGNS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); if (parent) parent.appendChild(e); return e; };
let nodeEls = {}, contEls = {};
function renderStatic() {
  const LC = $('#L-cont'), LU = $('#L-under'), LN = $('#L-nodes');
  LC.innerHTML = ''; LU.innerHTML = ''; LN.innerHTML = ''; nodeEls = {}; contEls = {};
  D.containers.forEach(c => {
    if (c.kind === 'plain') return;
    const g = el('g', { class: 'node', 'data-id': c.id }, LC);
    const r = el('rect', { x: c.x, y: c.y, width: c.w, height: c.h, rx: c.kind === 'site' ? 12 : 8,
      fill: c.kind === 'site' ? 'none' : c.kind === 'lan' ? 'var(--lan-fill)' : 'var(--host-fill)', stroke: c.kind === 'lan' ? 'var(--lan-stroke)' : 'var(--border2)', 'stroke-width': 1,
      'stroke-dasharray': c.kind === 'site' ? '5 4' : c.kind === 'lan' ? '2 3' : '' }, g);
    if (c.label) el('text', { x: c.x + 12, y: c.y + 17, class: 'c-title' }, g).textContent = c.label;
    if (c.sub) el('text', { x: c.x + c.w - 12, y: c.y + 17, class: 'c-sub', 'text-anchor': 'end' }, g).textContent = c.sub;
    if (c.note) el('title', {}, g).textContent = c.note;
    g.addEventListener('click', e => { e.stopPropagation(); showDetail({ type: 'node', id: c.id }); toPane('detail'); });
    contEls[c.id] = { g, r };
  });
  drawUnderlay(LU);
  D.nodes.forEach(n => {
    const g = el('g', { class: 'node', 'data-id': n.id }, LN);
    const isPeer = n.kind === 'peer' || n.kind === 'proxy';
    const fill = isPeer && !n.missing ? 'var(--peer-fill)' : n.kind === 'service' ? 'var(--svc-fill)' : n.kind === 'external' ? 'var(--ext-fill)' : n.kind === 'subnet' ? 'none' : n.layout === 'top' ? 'var(--host-fill)' : 'var(--guest-fill)';
    const stroke = n.missing ? 'var(--bad)' : isPeer ? 'var(--peer)' : 'var(--border2)';
    const small = n.kind === 'service' || n.kind === 'proxy';
    const r = el('rect', { x: n.x, y: n.y, width: n.w, height: n.h, rx: small ? 4 : 6, fill, stroke, 'stroke-width': 1,
      'stroke-dasharray': n.kind === 'external' || n.kind === 'subnet' || n.missing ? '4 3' : n.kind === 'proxy' ? '3 2' : '' }, g);
    const tc = isPeer && !n.missing ? 'var(--peer-text)' : 'var(--text)';
    if (small || (!n.sub && n.layout !== 'top')) {
      el('text', { x: n.x + n.w / 2, y: n.y + n.h / 2 + 4, 'text-anchor': 'middle', class: small ? '' : 'n-title', fill: tc, 'font-size': small ? 11 : 13 }, g).textContent = n.label;
    } else if (n.layout === 'top') {
      el('text', { x: n.x + 10, y: n.y + 17, class: 'n-title', fill: tc }, g).textContent = n.label;
      el('text', { x: n.x + n.w - 10, y: n.y + 17, 'text-anchor': 'end', class: 'n-sub', fill: 'var(--muted)' }, g).textContent = n.sub || '';
    } else {
      const mid = n.y + n.h / 2;
      el('text', { x: n.x + n.w / 2, y: mid - 3, 'text-anchor': 'middle', class: 'n-title', fill: tc }, g).textContent = n.label;
      el('text', { x: n.x + n.w / 2, y: mid + 12, 'text-anchor': 'middle', class: 'n-sub', fill: 'var(--muted)' }, g).textContent = n.sub;
    }
    const dot = el('circle', { cx: n.x + n.w - 7, cy: n.y + (n.layout === 'top' ? 9 : 7), r: 3.5, fill: 'none' }, g);
    el('title', {}, g).textContent = n.label + (n.ip ? ' · ' + n.ip : '') + (n.kind === 'peer' && !n.missing ? (n.connected ? ' · online' : ' · offline') : '') + (n.note ? '\n' + n.note : '');
    g.addEventListener('click', e => { e.stopPropagation(); showDetail({ type: 'node', id: n.id }); toPane('detail'); });
    g.addEventListener('dblclick', e => { e.stopPropagation(); if (n.kind === 'peer' && !n.missing) { state.tab = 'peers'; if (!state.sel.peers.includes(n.id)) toggle('peers', n.id); state.detail = null; update(); } });
    nodeEls[n.id] = { g, r, fill, stroke, dot };
  });
}

// Underlay: a box with 3+ links is a hub; its links become one horizontal bus in the free band
// between the hub's row and the boxes below it, with vertical drops (like a network diagram).
function outerBox(id) {
  let p = id, last = id, n = 0;
  while (p && n++ < 50) { const c = conts[p]; if (c && c.kind !== 'plain') last = p; p = parentOf(p); }
  return bbox(last);
}
// A drop into a box passes the title lines of the containers around it: move it right of their
// titles (and left of their right-hand sub text) when the box is wide enough.
function avoidTitles(id, b, x) {
  let p = parentOf(id), n = 0;
  while (p && n++ < 50) {
    const ce = contEls[p];
    if (ce) ce.g.querySelectorAll('text').forEach(t => {
      const tb = t.getBBox();
      if (x >= tb.x - 6 && x <= tb.x + tb.width + 6) {
        const right = tb.x + tb.width + 10, left = tb.x - 10;
        if (right <= b.x + b.w - 8) x = right; else if (left >= b.x + 8) x = left;
      }
    });
    p = parentOf(p);
  }
  return x;
}
function drawUnderlay(LU) {
  const links = D.links || [], used = new Set(), cnt = {};
  const line = (x1, y1, x2, y2) => el('line', { x1, y1, x2, y2, stroke: 'var(--line)', 'stroke-width': 1.1 }, LU);
  links.forEach(([a, b]) => { cnt[a] = (cnt[a] || 0) + 1; cnt[b] = (cnt[b] || 0) + 1; });
  Object.keys(cnt).filter(k => cnt[k] >= 3).sort((a, b) => cnt[b] - cnt[a]).forEach(hub => {
    const idx = links.map((l, i) => i).filter(i => !used.has(i) && links[i].includes(hub));
    if (idx.length < 3) return;
    const ends = [hub, ...idx.map(i => links[i][0] === hub ? links[i][1] : links[i][0])].filter(bbox);
    const H = outerBox(hub); if (!H) return;
    const upper = [], lower = [];
    ends.forEach(e => { const o = outerBox(e); (o.y < H.y + H.h ? upper : lower).push(e); });
    const upBottom = Math.max(...upper.map(e => { const o = outerBox(e); return o.y + o.h; }));
    const lowTop = lower.length ? Math.min(...lower.map(e => outerBox(e).y)) : upBottom + 16;
    if (lowTop - upBottom < 4) return; // no free band: fall back to straight lines
    const busY = (upBottom + lowTop) / 2, xs = [];
    ends.forEach(e => {
      const b = bbox(e); let x = b.x + b.w / 2;
      if (!upper.includes(e)) x = avoidTitles(e, b, x);
      xs.push(x);
      if (upper.includes(e)) line(x, b.y + b.h, x, busY); else line(x, busY, x, b.y);
    });
    line(Math.min(...xs), busY, Math.max(...xs), busY);
    idx.forEach(i => used.add(i));
  });
  links.forEach(([a, b], i) => {
    if (used.has(i)) return;
    const A = anchorBox(a), B = anchorBox(b); if (!A || !B) return;
    const [ax, ay] = edgePoint(A, B.x + B.w / 2, B.y + B.h / 2), [bx, by] = edgePoint(B, A.x + A.w / 2, A.y + A.h / 2);
    line(ax, ay, bx, by);
  });
}

// ---------- dynamic render ----------
function hexA(hex, a) { const n = parseInt(hex.slice(1), 16); return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`; }
function edgePoint(b, tx, ty) {
  const cx = b.x + b.w / 2, cy = b.y + b.h / 2, dx = tx - cx, dy = ty - cy;
  if (!dx && !dy) return [cx, cy];
  const sx = dx ? (b.w / 2) / Math.abs(dx) : Infinity, sy = dy ? (b.h / 2) / Math.abs(dy) : Infinity;
  const s = Math.min(sx, sy); return [cx + dx * s, cy + dy * s];
}
// The path of one arrow. Usually a gentle curve between the facing edges. Two cases would leave almost nothing
// visible but the arrowhead, so they loop around the side instead:
// - a box and the box (group, network, host) it sits in: out of the inner box's side, up into the outer box's
//   title strip;
// - neighbours only a few pixels apart, or boxes in one column/row of the same box (a straight line would cross
//   the boxes in between): out of one box's side and back into the other's, like a bracket.
// The loop takes the side towards the edge of the enclosing box, away from the neighbouring column.
const LOOP = 30;
function segPath(a, b, A, B, nth, order) {
  const spread = LOOP + order * 7 + (nth - 1) * 9;
  const inA = within(a, b), inB = !inA && within(b, a);
  if (inA || inB) {
    const inner = inA ? A : B, outer = inA ? bbox(b) : bbox(a), head = inA ? B : A;
    const left = inner.x - outer.x < outer.x + outer.w - (inner.x + inner.w), n = left ? -1 : 1;
    const sx = left ? inner.x : inner.x + inner.w, sy = inner.y + inner.h / 2;
    const ex = Math.min(Math.max(sx + n * Math.min(spread * 0.6, 16), head.x + 6), head.x + head.w - 6), ey = head.y + head.h;
    const p0 = [sx, sy], c0 = [sx + n * spread, sy], c1 = [ex, ey + Math.max(18, (sy - ey) * 0.6)], p1 = [ex, ey];
    const [f, fc, tc, t] = inA ? [p0, c0, c1, p1] : [p1, c1, c0, p0];
    return `M${f} C${fc} ${tc} ${t}`;
  }
  const [ax, ay] = edgePoint(A, B.x + B.w / 2, B.y + B.h / 2), [bx, by] = edgePoint(B, A.x + A.w / 2, A.y + A.h / 2);
  const dx = bx - ax, dy = by - ay, len = Math.hypot(dx, dy) || 1;
  const overlapX = Math.min(A.x + A.w, B.x + B.w) - Math.max(A.x, B.x), overlapY = Math.min(A.y + A.h, B.y + B.h) - Math.max(A.y, B.y);
  // in one column / row of the same box, a straight line would also run through the boxes in between
  if ((overlapX > 0 || overlapY > 0) && (len < 40 || parentOf(a) === parentOf(b))) {
    const far = spread + Math.min(36, len * 0.12); // longer brackets further out, so they nest
    let P = null; // the first enclosing box with room beside the pair (columns of the same width don't count)
    for (let q = parentOf(a), i = 0; q && i < 50 && !P; q = parentOf(q), i++) { const c = bbox(q); if (c && c.w > A.w * 1.4 && c.h > A.h * 1.4) P = c; }
    P = P || { x: A.x - 1, y: A.y - 1, w: A.w + 2, h: A.h + 2 };
    if (overlapX > 0) { // stacked: loop out to the left or right
      const left = (A.x + A.w / 2) < P.x + P.w / 2, n = left ? -1 : 1, x0 = left ? A.x : A.x + A.w, x1 = left ? B.x : B.x + B.w;
      const y0 = A.y + A.h / 2, y1 = B.y + B.h / 2, cx = (left ? Math.min(x0, x1) : Math.max(x0, x1)) + n * far;
      return `M${x0},${y0} C${cx},${y0} ${cx},${y1} ${x1},${y1}`;
    }
    const up = (A.y + A.h / 2) < P.y + P.h / 2, n = up ? -1 : 1, y0 = up ? A.y : A.y + A.h, y1 = up ? B.y : B.y + B.h; // side by side
    const x0 = A.x + A.w / 2, x1 = B.x + B.w / 2, cy = (up ? Math.min(y0, y1) : Math.max(y0, y1)) + n * far;
    return `M${x0},${y0} C${x0},${cy} ${x1},${cy} ${x1},${y1}`;
  }
  const mx = (ax + bx) / 2, my = (ay + by) / 2;
  const bend = Math.min(60, len * 0.15) * (nth % 2 ? 1 : -1) * Math.ceil(nth / 2) + order * 4;
  return `M${ax},${ay} Q${mx - dy / len * bend},${my + dx / len * bend} ${bx},${by}`;
}
function anchorBox(id) { const b = bbox(id); if (!b) return null; if (conts[id] || b.layout === 'top') return { x: b.x, y: b.y, w: b.w, h: 26 }; return b; }
function update() {
  if (!D) return;
  const { segs, hl, F } = compute();
  const active = state.sel[state.tab].length > 0;
  const focusOnly = $('#optFocusOnly').checked, anim = $('#optAnim').checked;
  for (const id in nodeEls) {
    const { g, r, fill, stroke } = nodeEls[id], c = hl.get(id), n = nodes[id];
    r.setAttribute('stroke', c || stroke); r.setAttribute('stroke-width', c ? 2.4 : 1);
    r.setAttribute('fill', c ? hexA(c, 0.16) : fill);
    let op = n.status ? 0.55 : 1; // stopped guests / offline nodes
    if (active && !c) op = n.kind === 'peer' ? 0.5 : (n.layout === 'top' ? 0.6 : 0.25);
    g.style.opacity = op;
  }
  for (const id in contEls) { const { r } = contEls[id], c = hl.get(id); r.setAttribute('stroke', c || (conts[id].kind === 'lan' ? 'var(--lan-stroke)' : 'var(--border2)')); r.setAttribute('stroke-width', c ? 2 : 1); }
  const LR = $('#L-rings'); LR.innerHTML = '';
  if (!isFocusTab(state.tab)) F.forEach(id => { const b = nodes[id]; if (b) el('rect', { x: b.x - 4, y: b.y - 4, width: b.w + 8, height: b.h + 8, rx: 8, fill: 'none', stroke: 'var(--accent)', 'stroke-width': 1.5, 'stroke-dasharray': '4 3' }, LR); });
  const LS = $('#L-segs'); LS.innerHTML = ''; const defs = $('#defs'); defs.innerHTML = '';
  const itemOrder = [...new Set(segs.map(s => s.item))];
  const markers = {};
  const marker = c => { if (markers[c]) return markers[c]; const id = 'm' + c.slice(1); const m = el('marker', { id, viewBox: '0 0 10 10', refX: 8, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' }, defs); el('path', { d: 'M1 1L9 5L1 9z', fill: c }, m); return markers[c] = id; };
  const pairCount = {};
  segs.forEach(s => {
    const A = anchorBox(s.a), B = anchorBox(s.b); if (!A || !B) return;
    const c = colorFor(s.item);
    const k = [s.a, s.b].sort().join('~'); const nth = pairCount[k] = (pairCount[k] || 0) + 1;
    const d = segPath(s.a, s.b, A, B, nth, itemOrder.indexOf(s.item));
    const faint = F.size && !isFocusTab(state.tab) && ![...s.origins].some(o => o === '*' || F.has(o));
    if (faint && focusOnly) return;
    const mk = `url(#${marker(c)})`;
    const p = el('path', { d, class: 'seg', stroke: c, 'stroke-width': s.style === 'mesh' ? 2.2 : 1.8,
      'stroke-dasharray': DASH[s.style] ?? '', 'stroke-linecap': 'round', 'marker-end': mk, opacity: faint ? 0.12 : 0.9 }, LS);
    if (s.bi) p.setAttribute('marker-start', mk);
    if (anim && !faint && s.style === 'mesh') el('path', { d: p.getAttribute('d'), class: 'seg flowing', stroke: 'var(--panel)', 'stroke-width': 1, 'stroke-dasharray': '2 13', opacity: 0.85 }, LS);
  });
  renderTabs(); renderList(F); renderCrumbs(F); renderPanes();
  if (state.detail) showDetail(state.detail, true);
  else if (state.sel[state.tab].length) showDetail({ type: 'item', tab: state.tab, id: state.sel[state.tab].at(-1) }, true);
  else showDetail(null, true);
  syncURL();
}
// the address bar names the box whose details are open (#node=<id>), so it can be shared or bookmarked
function syncURL() {
  const h = state.detail?.type === 'node' ? '#node=' + encodeURIComponent(state.detail.id) : '';
  if (location.hash !== h) history.replaceState(history.state, '', h || location.pathname + location.search);
}
const nodeFromHash = () => { const m = location.hash.match(/^#node=(.+)$/); return m ? decodeURIComponent(m[1]) : null; };
function focusNode(id) { // details + the box in the middle of the map, zoomed in a little
  const b = nodes[id] || conts[id]; if (!b) return;
  showDetail({ type: 'node', id });
  const w = Math.min(D.meta.w, Math.max(b.w * 2.5, 700)), h = w * D.meta.h / D.meta.w;
  vb = { x: b.x + b.w / 2 - w / 2, y: b.y + b.h / 2 - h / 2, w, h }; setVB(); fitted = false;
  if (PHONE.matches && !FULL()) setPane('detail');
}
window.addEventListener('hashchange', () => { const id = nodeFromHash(); if (id && D) { focusNode(id); update(); } });

// ---------- sidebar ----------
function renderTabs() {
  $('#tabs').innerHTML = TABS.map(t => {
    const n = state.sel[t.id].length, w = t.id === 'findings' ? D.findings.filter(f => f.level === 'warn').length : t.id === 'status' ? (MON?.checks || []).filter(c => c.state === 'down').length : 0;
    return `<button data-t="${t.id}" class="${t.id === state.tab ? 'on' : ''}">${t.label}${n ? `<span class="n">${n}</span>` : ''}${w ? `<span class="w">${w}</span>` : ''}</button>`;
  }).join('');
}
const HINTS = { peers: 'Select peers: everything each may reach. They become the focus for other tabs.', groups: 'Select groups: highlights their peers and resources and sets the focus.', policies: 'Select policies: draws the allowed paths. Focus peers are emphasised.', networks: 'Routing peers and the resources they serve.', routes: 'Who gets the route and where its traffic goes.', services: 'Public path to the proxy, the hops to the target, plus mesh-direct from focus peers.', zones: 'Highlights the targets of each record.', physical: 'Sites and hosts; selected ones set the focus.', flows: 'Traffic outside NetBird\'s own paths: described in the overlay, plus the derived flows of L4 proxy services.', findings: 'Things worth a look. Select one to highlight what it is about.', status: 'Every check, problems first. Select one to see it on the map and its graph.' };
function renderList(F) {
  const t = TAB[state.tab]; const q = state.q.toLowerCase();
  let items = t.items().filter(i => !q || (i.label + ' ' + i.sub).toLowerCase().includes(q));
  const rel = Object.fromEntries(items.map(i => [i.id, relevance(state.tab, i.id, F)]));
  if (F.size && !isFocusTab(state.tab)) items = items.slice().sort((a, b) => (rel[b.id] > 0) - (rel[a.id] > 0));
  $('#list').innerHTML = items.map(i => {
    const on = state.sel[state.tab].includes(i.id), c = on ? colorFor(state.tab + ':' + i.id) : '';
    const r = rel[i.id];
    const right = i.level ? `<span class="lv ${esc(i.lvClass || i.level)}">${esc(i.level)}</span>` : r ? `<span class="b" title="focus peers involved">${r}</span>` : '<span></span>';
    return `<div class="item ${i.off ? 'off' : ''} ${r === 0 ? 'dimmed' : ''}" data-id="${esc(i.id)}" style="${on ? `border-left-color:${c};background:${hexA(c, .08)}` : ''}">
      <span class="sw" style="${on ? `background:${c};border-color:${c}` : ''}"></span>
      <span><div class="l" title="${esc(i.label)}">${esc(i.label)}</div>${i.level ? '' : `<div class="s">${esc(i.sub)}</div>`}</span>${right}</div>`;
  }).join('') || '<div class="hint">Nothing here.</div>';
  $('#hint').textContent = HINTS[state.tab] + ' Click = add, Alt+click = only this.';
}
function itemLabel(tab, id) { return TAB[tab].items().find(i => i.id === id)?.label || id; }
function renderCrumbs(F) {
  const parts = [];
  TABS.forEach(t => state.sel[t.id].forEach(id => parts.push(`<span class="crumb" style="background:${hexA(colorFor(t.id + ':' + id), .14)};color:var(--text)">${t.label}: ${esc(itemLabel(t.id, id)).slice(0, 60)}<button data-x="${t.id}|${esc(id)}" aria-label="remove">×</button></span>`)));
  if (F.size && !isFocusTab(state.tab)) parts.unshift(`<span class="crumb">focus: ${F.size} peer${F.size > 1 ? 's' : ''}</span>`);
  $('#crumbs').innerHTML = parts.join('');
}

// ---------- detail ----------
const chip = (tab, id, text) => `<span class="chip" data-go="${tab}|${esc(id)}">${esc(text ?? id)}</span>`;
const nodeChip = id => `<span class="chip" data-node="${esc(id)}">${esc(label(id))}</span>`;
// the nearest enclosing box that is drawn (layout-only rows/columns have no label and aren't places)
const placeOf = id => { let p = id, n = 0; while (p && n++ < 50 && conts[p] && conts[p].kind === 'plain') p = conts[p].in; return p; };
// the name to use for this box in the overlay (at …, flows, continues_to) – click copies it
const slugOf = t => String(t || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
// a service inside a box (services_inside) is written box/service in the overlay; everything else by its id
const refName = id => {
  const n = nodes[id], tail = n && '-' + slugOf(n.label);
  if (n && id.endsWith(tail)) {
    const owner = id.slice(0, -tail.length);
    if (owner && (nodes[owner] || conts[owner])) return owner + '/' + n.label; // e.g. nb-control/traefik, docker/web :3009
  }
  return id;
};
const refHtml = id => { const r = refName(id); return `<div class="ref muted">in the overlay: <code class="copy" data-copy="${esc(r)}" title="click to copy – use it after at, in traffic_outside_netbird or continues_to">${esc(r)}</code></div>`; };
const groupChip = g => chip('groups', g);
const none = '<span class="muted">none</span>';
// flows that touch a box or anything inside it; "via" names the inner boxes they touch
function flowsHtml(id) {
  const fl = D.flows.map(f => {
    const ends = new Set(f.segs.flatMap(s => [s[0], s[1]]).filter(e => e === id || within(e, id)));
    return ends.size ? { f, via: [...ends].filter(e => e !== id) } : null;
  }).filter(Boolean);
  if (!fl.length) return '';
  const lbl = e => nodes[e]?.label || conts[e]?.label || e;
  return `<div class="k">Flows</div><div class="chips">${fl.map(({ f, via }) => chip('flows', f.name, f.name + (via.length ? ' · via ' + via.slice(0, 3).map(lbl).join(', ') + (via.length > 3 ? ' …' : '') : ''))).join('')}</div>`;
}
// the DNS name a site / server is reached by from outside (overlay public_name) – click copies it
const publicNameHtml = pn => pn ? `<div class="ref muted">reached from outside as <code class="copy" data-copy="${esc(pn)}" title="click to copy">${esc(pn)}</code></div>` : '';
function nodeHtml(id) {
  const n = nodes[id], c = conts[id];
  let h = '';
  if (c) {
    h += `<h2>${esc(c.label)}</h2><div class="mono muted">${esc(c.kind)} ${esc(c.sub || '')}</div>` + refHtml(c.id);
    if (c.note) h += `<p class="muted">${esc(c.note)}</p>`;
    h += publicNameHtml(c.public_name);
    h += `<div class="k">Contains peers</div><div class="chips">${peers.filter(p => within(p.id, c.id)).map(p => chip('peers', p.id, p.label)).join('') || none}</div>`;
    h += flowsHtml(c.id);
    h += `<div class="k">Select</div><div class="chips">${chip('physical', c.id, 'highlight ' + c.label)}</div>`;
    h += monitorHtml(x => x.node === c.id);
    return h;
  }
  if (!n) return '';
  h += `<h2>${esc(n.label)}</h2><div class="mono muted">${esc(n.ip || n.sub || '')}</div>` + refHtml(n.id);
  if (n.kind === 'peer' && !n.missing) h += `<div class="st ${n.connected ? 'on' : ''}"><i></i>${n.connected ? 'online' : 'offline' + (n.last_seen ? ', last seen ' + ago(n.last_seen) : '')}${n.login_expired ? ' · login expired' : ''}</div>`;
  if (n.missing) h += `<div class="warn">The overlay names this peer, but NetBird has no peer with that name.</div>`;
  if (n.status) h += `<div class="warn">${esc(n.status)}</div>`;
  if (n.auto_placed) h += `<div class="rule">Placed automatically: ${esc(n.auto_placed)}. Add it to the overlay to fix its spot.</div>`;
  if (n.note) h += `<p class="muted">${esc(n.note)}</p>`;
  h += publicNameHtml(n.public_name);
  if (n.dns || n.os) h += `<div class="rule">${esc(n.dns || '')}${n.os ? ' · ' + esc(n.os) : ''}${n.version ? ' · NetBird ' + esc(n.version) : ''}</div>`;
  const where = placeOf(n.in);
  h += `<div class="k">Location</div><div class="chips">${where && !where.startsWith('_') ? nodeChip(where) : '<span class="muted">top level</span>'}</div>`;
  if (n.kind === 'peer' && !n.missing) {
    h += `<div class="k">Groups</div><div class="chips">${(n.groups || []).map(groupChip).join('') || none}</div>`;
    const { out, inn } = policiesOfNode(n.id);
    h += `<div class="k">Policies as source</div><div class="chips">${out.map(p => chip('policies', p.id, p.name)).join('') || none}</div>`;
    h += `<div class="k">Policies reaching it</div><div class="chips">${inn.map(p => chip('policies', p.id, p.name)).join('') || none}</div>`;
    const rts = D.routes.filter(r => r.peers.includes(n.id) || (r.dist || []).some(g => g === 'All' || (n.groups || []).includes(g)));
    if (rts.length) h += `<div class="k">Routes</div><div class="chips">${rts.map(r => chip('routes', r.id, (r.peers.includes(n.id) ? 'routes ' : 'uses ') + r.name)).join('')}</div>`;
    const nets = D.networks.filter(x => x.routers.includes(n.id));
    if (nets.length) h += `<div class="k">Routing peer of</div><div class="chips">${nets.map(x => chip('networks', x.id, x.name)).join('')}</div>`;
    h += `<div class="k">Select</div><div class="chips">${chip('peers', n.id, 'show what it can reach')}</div>`;
  }
  if (n.kind === 'proxy') h += `<div class="warn">Embedded proxy peer: hidden from the peer list; policies don't apply, NetBird gives it access to service targets.</div>`;
  const rs = resources.filter(r => r.node === n.id);
  if (rs.length) {
    h += `<div class="k">NetBird resources</div>` + rs.map(r => `<div class="rule"><b>${esc(r.name)}</b> <span class="mono">${esc(r.address)}</span> · ${chip('networks', r.network, netById[r.network]?.name)} ${r.groups.map(groupChip).join(' ')}</div>`).join('');
  }
  if (n.kind !== 'peer') {
    const reach = policiesOfNode(n.id).inn;
    if (reach.length || rs.length) h += `<div class="k">Policies reaching it</div><div class="chips">${reach.map(p => chip('policies', p.id, p.name)).join('') || none}</div>`;
  }
  const sv = servicesOfNode(n.id);
  if (sv.length) h += `<div class="k">Services</div><div class="chips">${sv.map(s => chip('services', s.id, s.domain)).join('')}</div>`;
  const zr = D.zones.flatMap(z => z.records.filter(r => r.node === n.id).map(r => [z, r]));
  if (zr.length) h += `<div class="k">DNS records</div>` + zr.map(([z, r]) => `<div class="rule"><b>${esc(r.name)}</b> <span class="mono">${esc(r.type)} ${esc(r.content)}</span> · ${chip('zones', z.id, z.name)}</div>`).join('');
  h += flowsHtml(n.id);
  h += monitorHtml(c => c.node === n.id);
  return h;
}
function itemHtml(tab, id) {
  if (tab === 'peers' || tab === 'physical') return nodeHtml(id);
  const o = find(tab, id);
  let h = '';
  if (tab === 'groups') {
    h += `<h2>${esc(id)}</h2><div class="muted">group</div>`;
    h += `<div class="k">Peers</div><div class="chips">${groupPeers(id).map(p => chip('peers', p, label(p))).join('') || none}</div>`;
    const rs = groupRes(id); if (rs.length) h += `<div class="k">Resources</div><div class="chips">${rs.map(r => `<span class="chip" data-node="${esc(r.node)}">${esc(r.name + ' ' + r.address)}</span>`).join('')}</div>`;
    const ps = D.policies.filter(p => p.rules.some(r => (r.src || []).includes(id) || (r.dst || []).includes(id)));
    h += `<div class="k">Used in policies</div><div class="chips">${ps.map(p => chip('policies', p.id, p.name)).join('') || none}</div>`;
    const rt = D.routes.filter(r => (r.dist || []).includes(id) || (r.acg || []).includes(id));
    if (rt.length) h += `<div class="k">Used in routes</div><div class="chips">${rt.map(r => chip('routes', r.id, r.name)).join('')}</div>`;
    const sv = D.services.filter(s => (s.groups || []).includes(id));
    if (sv.length) h += `<div class="k">SSO group of services</div><div class="chips">${sv.map(s => chip('services', s.id, s.domain)).join('')}</div>`;
    const zs = D.zones.filter(z => (z.dist || []).includes(id));
    if (zs.length) h += `<div class="k">DNS zone distribution</div><div class="chips">${zs.map(z => chip('zones', z.id, z.name)).join('')}</div>`;
    return h;
  }
  if (!o) return '';
  if (tab === 'policies') {
    h += `<h2>${esc(o.name)}</h2><div class="muted">${o.enabled ? 'enabled' : 'disabled'}${o.description ? '\n' + esc(o.description) : ''}</div>`;
    o.rules.forEach(r => {
      h += `<div class="k">Rule ${esc(r.name || '')} · ${esc(portsTxt(r))} · ${r.bidirectional ? 'both ways' : 'one-way'}${r.enabled ? '' : ' · disabled'}${r.action === 'drop' ? ' · DROP' : ''}</div>`;
      h += `<div class="rule">from ${(r.src || []).map(groupChip).join(' ')} ${(r.src_peers || []).map(nodeChip).join(' ')}</div>`;
      h += `<div class="rule">to ${(r.dst || []).map(groupChip).join(' ')} ${(r.dst_peers || []).map(nodeChip).join(' ')} ${(r.dst_res || []).map(x => resById[x] ? nodeChip(resById[x].node) : '').join(' ')}</div>`;
      h += `<div class="rule">source peers: ${ruleSources(r).map(nodeChip).join(' ') || none}</div>`;
      const eps = [...new Set(Object.values(r.dst_endpoints || {}).flat())];
      if (eps.length) h += `<div class="rule">ports land on: ${eps.map(nodeChip).join(' ')}</div>`;
      const via = new Set(); ruleTargets(r).forEach(t => t.kind === 'res' && netById[t.res.network]?.routers.forEach(R => via.add(R)));
      if (via.size) h += `<div class="rule">via routing peers: ${[...via].map(nodeChip).join(' ')}</div>`;
    });
  }
  if (tab === 'networks') {
    h += `<h2>${esc(o.name)}</h2>${o.description ? `<div class="muted">${esc(o.description)}</div>` : ''}`;
    h += `<div class="k">Routing peers</div><div class="chips">${o.routers.map(nodeChip).join('') || none}</div>`;
    h += `<div class="k">Resources</div>` + o.resources.map(r => `<div class="rule"><span class="chip" data-node="${esc(r.node)}">${esc(r.name)}</span> <span class="mono">${esc(r.address)}</span> ${r.groups.map(groupChip).join(' ')}${r.enabled ? '' : ' (disabled)'}</div>`).join('');
  }
  if (tab === 'routes') {
    h += `<h2>${esc(o.name)}</h2><div class="mono muted">${esc(o.network)}${o.enabled ? '' : ' · disabled'}</div>`;
    h += `<div class="k">Routing peers</div><div class="chips">${o.peers.map(nodeChip).join('') || none}</div>`;
    h += `<div class="k">Distribution</div><div class="chips">${(o.dist || []).map(groupChip).join('') || none}</div>`;
    h += `<div class="k">Access-control groups</div><div class="chips">${(o.acg || []).map(groupChip).join('') || '<span class="warn">none – allow-all on the routing peer</span>'}</div>`;
  }
  if (tab === 'services') {
    h += `<h2>${esc(o.domain)}</h2><div class="muted">${o.enabled ? '' : 'disabled · '}${esc(o.status || '')}${o.mode ? ' · ' + esc(o.mode) : ''}${o.private ? ' · private (mesh only)' : ''}</div>`;
    h += `<div class="k">Access</div><div class="rule">${esc(o.auth_text)} ${(o.groups || []).map(groupChip).join(' ')}</div>`;
    o.targets.forEach(t => {
      h += `<div class="k">Target ${esc(t.path || '/')}${t.access && t.access !== 'inherit' ? ' · ' + esc(t.access) : ''}${t.enabled ? '' : ' · disabled'}</div>`;
      h += `<div class="rule">${t.node ? nodeChip(t.node) : esc(t.label || t.host || '?')} <span class="mono">${esc(t.host || '')}${t.port ? ':' + t.port : ''}</span>${t.network ? ' via ' + chip('networks', t.network, netById[t.network]?.name) : ''}${t.direct ? ' · direct upstream' : ''}</div>`;
      if (t.then?.length) h += `<div class="rule">then ${t.then.map(nodeChip).join(' ')}</div>`;
      if (!t.node) h += `<div class="warn">Not on the map – add an address or endpoint for it in the overlay.</div>`;
    });
    if (o.note) h += `<div class="warn">${esc(o.note)}</div>`;
    if (!D.entry.proxy) h += `<div class="warn">Set services.proxy in the overlay to draw the hops from the proxy.</div>`;
    h += monitorHtml(c => c.service === o.id);
  }
  if (tab === 'zones') {
    h += `<h2>${esc(o.name)}</h2><div class="muted">${o.enabled ? '' : 'disabled · '}distribution ${(o.dist || []).map(groupChip).join(' ')}</div><div class="k">Records</div>`;
    h += o.records.map(r => `<div class="rule"><b>${esc(r.name)}</b> <span class="mono">${esc(r.type)} ${esc(r.content)}</span>${r.node ? ' → ' + nodeChip(r.node) : ''}</div>`).join('');
  }
  if (tab === 'flows') {
    h += `<h2>${esc(o.name)}</h2><div class="muted">from the overlay${o.note ? '\n' + esc(o.note) : ''}</div><div class="k">Hops</div>`;
    h += o.segs.map(s => `<div class="rule">${nodeChip(s[0])} → ${nodeChip(s[1])} <span class="mono">${esc(s[2])}</span></div>`).join('');
  }
  return h;
}
function showDetail(d, silent) {
  if (!silent) { state.detail = d; syncURL(); }
  const box = $('#detail');
  if (!d) {
    const warn = D ? D.findings.filter(f => f.level === 'warn').length : 0;
    box.innerHTML = `<h2>Nothing selected</h2><p class="muted">${PHONE.matches ? 'Pick items in the list, or tap anything on the map. Pinch to zoom, drag to pan.' : 'Pick items on the left, or click anything on the map. Double-click a peer to select it. Scroll to zoom, drag to pan.'}</p>` +
      (D ? `<p class="muted">${peers.length} peers (${peers.filter(p => p.connected).length} online) · ${D.groups.length} groups · ${D.policies.length} policies · ${D.networks.length} networks · ${D.services.length} services</p>` : '') +
      (warn ? `<p>${chip('findings', '__tab', warn + ' finding' + (warn > 1 ? 's' : '') + ' need a look')}</p>` : '');
    return;
  }
  box.innerHTML = d.type === 'node' ? nodeHtml(d.id) : d.tab === 'findings' ? findingHtml(d.id) : d.tab === 'status' ? statusHtml(d.id) : itemHtml(d.tab, d.id);
  loadGraphs();
}
function findingHtml(id) {
  const f = D.findings[+id]; if (!f) return '';
  return `<h2>${esc(f.level === 'warn' ? 'Warning' : 'Note')}</h2><p class="muted">${esc(f.text)}</p>` + (f.tab && f.ref ? `<div class="chips">${chip(f.tab, f.ref, 'open')}</div>` : '');
}

// ---------- events ----------
$('#tabs').addEventListener('click', e => { const b = e.target.closest('button'); if (!b) return; state.tab = b.dataset.t; state.q = ''; $('#q').value = ''; state.detail = null; update(); });
$('#list').addEventListener('click', e => {
  const it = e.target.closest('.item'); if (!it) return;
  toggle(state.tab, it.dataset.id, e.altKey);
  state.detail = state.sel[state.tab].includes(it.dataset.id) ? { type: 'item', tab: state.tab, id: it.dataset.id } : null;
  update();
  if (state.detail) toPane('detail');
});
$('#q').addEventListener('input', e => { state.q = e.target.value; renderList(focusPeers()); });
$('#clearTab').addEventListener('click', () => { state.sel[state.tab] = []; state.detail = null; update(); });
$('#clearAll').addEventListener('click', () => { TABS.forEach(t => state.sel[t.id] = []); state.detail = null; update(); });
['#optAnim', '#optFocusOnly', '#optPhys'].forEach(s => $(s).addEventListener('change', () => { $('#L-under').style.display = $('#optPhys').checked ? '' : 'none'; update(); }));
$('#crumbs').addEventListener('click', e => { const b = e.target.closest('button[data-x]'); if (!b) return; const i = b.dataset.x.indexOf('|'); const t = b.dataset.x.slice(0, i), id = b.dataset.x.slice(i + 1); state.sel[t] = state.sel[t].filter(x => x !== id); state.detail = null; update(); });
$('#detail').addEventListener('click', e => {
  const rg = e.target.closest('[data-range]');
  if (rg) { graphRange = rg.dataset.range; if (state.detail) showDetail(state.detail, true); else update(); return; }
  const cp = e.target.closest('[data-copy]');
  if (cp) {
    navigator.clipboard?.writeText(cp.dataset.copy).then(() => { cp.classList.add('copied'); setTimeout(() => cp.classList.remove('copied'), 900); }).catch(() => {});
    return;
  }
  const g = e.target.closest('[data-go]'), nd = e.target.closest('[data-node]');
  if (g) {
    const i = g.dataset.go.indexOf('|'); const t = g.dataset.go.slice(0, i), id = g.dataset.go.slice(i + 1);
    state.tab = t;
    if (id === '__tab') { state.detail = null; update(); return; }
    if (!state.sel[t].includes(id)) toggle(t, id);
    state.detail = { type: 'item', tab: t, id }; update();
  } else if (nd && nd.dataset.node) showDetail({ type: 'node', id: nd.dataset.node });
});
map.addEventListener('click', () => showDetail(null));

// ---------- panels on phones ----------
const PHONE = matchMedia('(max-width: 760px)');
function setPane(p) {
  document.body.dataset.pane = p;
  document.querySelectorAll('#panes button').forEach(b => b.classList.toggle('on', b.dataset.pane === p));
  $('.mapbar').classList.remove('open'); $('#optBtn').setAttribute('aria-expanded', 'false');
}
function toPane(p) { // switch on phones only, as a history step so "back" returns
  if (!PHONE.matches || FULL() || document.body.dataset.pane === p) return;
  history.replaceState({ pane: document.body.dataset.pane }, '');
  history.pushState({ pane: p }, '');
  setPane(p);
}
function renderPanes() {
  $('#paneListLabel').textContent = TAB[state.tab]?.label || 'List';
  const n = TABS.reduce((s, t) => s + state.sel[t.id].length, 0);
  $('#paneSel').textContent = n || '';
}
$('#panes').addEventListener('click', e => { const b = e.target.closest('button[data-pane]'); if (b) { history.replaceState({ pane: b.dataset.pane }, ''); setPane(b.dataset.pane); } });
window.addEventListener('popstate', e => setPane(e.state?.pane || 'map'));
$('#optBtn').addEventListener('click', e => { e.stopPropagation(); const o = $('.mapbar').classList.toggle('open'); $('#optBtn').setAttribute('aria-expanded', o); });
document.addEventListener('click', e => { if (!e.target.closest('.mapbar')) { $('.mapbar').classList.remove('open'); $('#optBtn').setAttribute('aria-expanded', 'false'); } });
setPane(history.state?.pane || 'map');

// ---------- zoom / pan ----------
let vb = { x: 0, y: 0, w: 100, h: 100 };
const setVB = () => map.setAttribute('viewBox', `${vb.x} ${vb.y} ${vb.w} ${vb.h}`);
let fitted = false; // the whole map is shown and nobody zoomed or panned since: keep it that way when the map changes
function fit() { vb = { x: 0, y: 0, w: D.meta.w, h: D.meta.h }; setVB(); fitted = true; }
function zoom(f, cx, cy) { fitted = false; cx ??= vb.x + vb.w / 2; cy ??= vb.y + vb.h / 2; vb = { x: cx - (cx - vb.x) * f, y: cy - (cy - vb.y) * f, w: vb.w * f, h: vb.h * f }; setVB(); }
// Zoom proportional to the scroll distance: a trackpad sends many small events, a mouse wheel a few
// big ones, so both feel the same. Pinch (ctrlKey on macOS) sends tiny deltas and gets more weight.
map.addEventListener('wheel', e => {
  e.preventDefault();
  let dy = e.deltaY * (e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? 400 : 1);
  const k = e.ctrlKey ? 0.006 : 0.0012;
  const f = Math.min(1.25, Math.max(0.8, Math.exp(dy * k)));
  const pt = map.createSVGPoint(); pt.x = e.clientX; pt.y = e.clientY;
  const p = pt.matrixTransform(map.getScreenCTM().inverse());
  zoom(f, p.x, p.y);
}, { passive: false });
let drag = null, pinch = null;
const ptrs = new Map();
const dist = (a, b) => Math.hypot(a.x - b.x, a.y - b.y), mid = (a, b) => ({ x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 });
map.addEventListener('pointerdown', e => {
  if (e.pointerType === 'mouse' && e.button) return;
  ptrs.set(e.pointerId, { x: e.clientX, y: e.clientY });
  if (ptrs.size === 1) drag = { x: e.clientX, y: e.clientY, vb: { ...vb }, moved: false, slop: e.pointerType === 'mouse' ? 3 : 8 };
  else if (ptrs.size === 2) {
    const [a, b] = [...ptrs.values()], ctm = map.getScreenCTM(); if (!ctm) return;
    pinch = { d: dist(a, b), m: mid(a, b), vb: { ...vb }, ctm: { a: ctm.a, d: ctm.d, e: ctm.e, f: ctm.f } };
    if (drag) drag.moved = true;
  }
});
window.addEventListener('pointermove', e => {
  if (!ptrs.has(e.pointerId)) return;
  ptrs.set(e.pointerId, { x: e.clientX, y: e.clientY });
  if (pinch && ptrs.size >= 2) {
    // keep the map point under the fingers' first midpoint under their current midpoint
    const [a, b] = [...ptrs.values()], m = mid(a, b), P = pinch, c = P.ctm;
    const f = Math.min(8, Math.max(0.05, P.d / Math.max(1, dist(a, b))));
    const ox = c.e + P.vb.x * c.a, oy = c.f + P.vb.y * c.d;
    const px = (P.m.x - c.e) / c.a, py = (P.m.y - c.f) / c.d;
    vb = { x: px - (m.x - ox) / c.a * f, y: py - (m.y - oy) / c.d * f, w: P.vb.w * f, h: P.vb.h * f }; setVB(); fitted = false;
    return;
  }
  if (!drag) return;
  const ctm = map.getScreenCTM(); const s = ctm ? 1 / ctm.a : 1;
  const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
  if (Math.abs(dx) + Math.abs(dy) > drag.slop) { drag.moved = true; map.classList.add('drag'); }
  if (drag.moved) { fitted = false; vb.x = drag.vb.x - dx * s; vb.y = drag.vb.y - dy * s; setVB(); }
});
function pointerEnd(e) {
  if (!ptrs.delete(e.pointerId)) return;
  if (ptrs.size >= 1) { // a finger lifted after a pinch: carry on panning with the other one
    pinch = null; const [r] = [...ptrs.values()];
    drag = { x: r.x, y: r.y, vb: { ...vb }, moved: true, slop: 8 };
    return;
  }
  pinch = null;
  if (drag?.moved) { const stop = ev => { ev.stopPropagation(); map.removeEventListener('click', stop, true); }; map.addEventListener('click', stop, true); setTimeout(() => map.removeEventListener('click', stop, true), 400); }
  drag = null; map.classList.remove('drag');
}
window.addEventListener('pointerup', pointerEnd);
window.addEventListener('pointercancel', pointerEnd);
$('#zIn').onclick = () => zoom(1 / 1.25); $('#zOut').onclick = () => zoom(1.25); $('#zFit').onclick = fit;

// ---------- full map (kiosk) ----------
// Only the map: header, list, details, legend and phone panel bar hidden; zoom, Fit and the status dots stay.
// ?view=full opens it directly (bookmarks, wall screens: plain full-window layout, as the browser's Fullscreen
// API needs a click); the button and the "f" key also ask the browser for real fullscreen. Esc or the button
// again returns. While shown whole, the map is fitted again on window resize and when the layout changes.
const FULL = () => document.body.classList.contains('full');
function setFull(on, gesture) {
  if (on === FULL()) return;
  document.body.classList.toggle('full', on);
  const b = $('#zFull'); b.setAttribute('aria-pressed', on); b.querySelector('span').textContent = on ? 'Exit' : 'Full';
  const u = new URL(location.href);
  if (on) u.searchParams.set('view', 'full'); else u.searchParams.delete('view');
  history.replaceState(history.state, '', u.pathname + u.search + u.hash);
  if (on && gesture && document.documentElement.requestFullscreen && !document.fullscreenElement)
    document.documentElement.requestFullscreen().catch(() => { });
  if (!on && document.fullscreenElement) document.exitFullscreen().catch(() => { });
  if (!on && PHONE.matches) setPane('map');
  renderStatus();
  if (D) requestAnimationFrame(fit);
}
$('#zFull').onclick = e => { e.stopPropagation(); setFull(!FULL(), true); };
document.addEventListener('keydown', e => {
  if (e.ctrlKey || e.metaKey || e.altKey || e.target.closest?.('input,textarea,select,[contenteditable]')) return;
  if ((e.key === 'f' || e.key === 'F') && !e.repeat) { e.preventDefault(); setFull(!FULL(), true); }
  else if (e.key === 'Escape' && FULL()) setFull(false);
});
// leaving the browser's fullscreen (its own Esc handling) leaves the full map too
document.addEventListener('fullscreenchange', () => { if (!document.fullscreenElement && FULL()) setFull(false); });
let resizeT = 0;
window.addEventListener('resize', () => { clearTimeout(resizeT); resizeT = setTimeout(() => { if (D && FULL() && fitted) fit(); }, 150); });
if (new URLSearchParams(location.search).get('view') === 'full') setFull(true, false);

// ---------- loading ----------
function renderStatus() {
  const st = $('#status');
  if (!STATUS) { st.textContent = ''; $('#fullStat').hidden = true; return; }
  st.classList.toggle('bad', !STATUS.ok);
  st.textContent = STATUS.ok ? `synced ${ago(STATUS.synced_at)} · ${STATUS.version}` : `sync failed${STATUS.stale ? ' (showing older data)' : ''}: ${STATUS.error || ''}`;
  st.title = STATUS.error || '';
  const fs = $('#fullStat'); fs.hidden = STATUS.ok; fs.textContent = st.textContent; fs.title = st.title;
}
let firstLoad = true, lastJSON = '';

// ---------- monitoring ----------
let MON = null;
const STATE_COLOR = { up: 'var(--on)', degraded: 'var(--warn)', down: 'var(--bad)', offline: 'var(--off)', unknown: 'none' };
const STATE_CLASS = { up: 'ok', degraded: 'warn', down: 'bad', offline: 'info', unknown: 'info' };
const statusCheck = id => { const i = id.lastIndexOf('|'); return (MON?.checks || []).find(c => c.id === id.slice(0, i) && c.by === id.slice(i + 1)); };
const fmtMs = v => v >= 100 ? Math.round(v) + ' ms' : v.toFixed(1) + ' ms';
function checkSub(c) {
  const l = c.last, parts = [c.state, c.kind + (c.kind === 'tcp' ? ' :' + c.port : ''), 'by ' + c.by];
  if (l && l.received) parts.push(fmtMs(l.med));
  if (l && l.loss > 0 && l.loss < 1) parts.push(Math.round(l.loss * 100) + '% loss');
  if (l && l.error && !l.received) parts.push(l.error.slice(0, 60));
  return parts.join(' · ');
}
function applyStatus() {
  if (!D) return;
  for (const id in nodeEls) {
    const { dot } = nodeEls[id], n = nodes[id]; if (!dot) continue;
    let st = MON?.nodes?.[id];
    if (!st && n.kind === 'peer' && !n.missing) st = n.connected ? 'up' : 'offline';
    dot.setAttribute('fill', STATE_COLOR[st] || 'none');
    dot.setAttribute('stroke', st === 'unknown' ? 'var(--off)' : 'none');
    dot.setAttribute('stroke-width', st === 'unknown' ? 1 : 0);
  }
}
let graphRange = '1d';
const graphCache = {};
const C = window.NetmapCharts;
function monitorHtml(filter) {
  // netmap's own view; what a mirror probe sees of the same check is noted next to it
  const cs = (MON?.checks || []).filter(c => !c.mirror).filter(filter);
  if (!cs.length) return '';
  let h = `<div class="k">Monitoring</div><div class="chips">${C.RANGES.map(r => `<span class="chip${r === graphRange ? ' on' : ''}" data-range="${r}">${r}</span>`).join('')}</div>`;
  h += `<div class="legend2"><span><i class="gsmoke" style="opacity:.45;height:8px"></i>spread</span><span>median by loss ${C.LOSS_STEPS.slice(0, 4).map(([, c]) => `<i style="background:${c};width:8px;margin:0 1px"></i>`).join('')}…</span><span><i class="gmark k-warn" style="height:8px"></i>incidents</span></div>`;
  cs.forEach(c => {
    const twins = (MON?.checks || []).filter(x => x.mirror && x.id === c.id).map(x => ` <span class="muted" style="font-size:11px">· ${esc(x.by)}: <span class="lv ${STATE_CLASS[x.state]}">${esc(x.state)}</span></span>`).join('');
    h += `<div class="rule"><span class="lv ${STATE_CLASS[c.state]}">${esc(c.state)}</span> <b>${esc(c.name)}</b>${twins} · ${esc(checkSub(c).split(' · ').slice(1).join(' · '))} <a class="mlink" href="monitor#checks/${encodeURIComponent(c.id + '|' + c.by)}">open in monitoring →</a>${c.state !== 'up' && c.reason ? `<div class="muted" style="font-size:12px">${esc(c.reason)}</div>` : ''}</div>`;
    if (c.last?.cert_expiry) h += `<div class="rule">certificate valid until ${esc(c.last.cert_expiry.slice(0, 10))}</div>`;
    if (c.link) h += `<div class="rule" style="font-size:12px">${c.link.status !== 'Connected' ? `NetBird: ${esc(c.link.status)} – no tunnel from netmap right now`
      : `NetBird: ${c.link.type === 'Relayed' ? 'relayed via ' + esc(c.link.relay) : 'direct (P2P)'} to <span class="mono">${esc(c.link.remote || '?')}</span> – internet path in monitoring`}</div>`;
    h += `<div class="graph" data-check="${esc(c.id)}" data-by="${esc(c.by)}"></div>`;
  });
  return h;
}
function statusHtml(id) {
  const c = statusCheck(id); if (!c) return '';
  return `<h2>${esc(c.name)}</h2><div class="muted">${esc(c.kind)} ${esc(c.target)}${c.port ? ':' + c.port : ''} · every ${c.interval} s · by ${esc(c.by)}</div>` +
    (c.node ? `<div class="k">On the map</div><div class="chips">${nodeChip(c.node)}</div>` : '') +
    (c.service ? `<div class="k">Service</div><div class="chips">${chip('services', c.service, D.services.find(s => s.id === c.service)?.domain)}</div>` : '') +
    monitorHtml(x => x.id === c.id && x.by === c.by);
}
async function cached(url) {
  const g = graphCache[url];
  if (g && Date.now() - g.at < 60000) return g.data;
  try { const r = await fetch(url, { cache: 'no-store' }); const data = r.ok ? await r.json() : null; graphCache[url] = { at: Date.now(), data }; return data; }
  catch (e) { return null; }
}
// the same SmokePing-style chart as the monitoring view (charts.js), incidents of the check shaded
async function loadGraphs() {
  for (const div of document.querySelectorAll('#detail .graph')) {
    const check = div.dataset.check, by = div.dataset.by, range = graphRange;
    const [d, inc] = await Promise.all([
      cached(`api/series?check=${encodeURIComponent(check)}&by=${encodeURIComponent(by)}&range=${range}`),
      cached(`api/monitor/incidents?check=${encodeURIComponent(check)}&limit=100`)]);
    if (!div.isConnected || range !== graphRange) continue;
    const marks = inc ? inc.current.concat(inc.past).filter(i => i.by === by || i.by === 'netbird').map(i => C.incMarkFor(i, check, false)) : [];
    const svg = C.latencySVG(d, 340, 140, { range, marks }), jit = C.jitterSVG(d, 340, 70, { range, marks });
    div.innerHTML = svg.startsWith('<svg') ? svg.replace('<svg ', '<svg class="gsvg" ') + (jit ? '<div class="gsub">jitter (light: slowest echo, dark: typical, dashed: usual)</div>' + jit.replace('<svg ', '<svg class="gsvg" ') : '') : '<div class="muted">no data yet</div>';
  }
}
function apply(resp) {
  STATUS = resp.status; renderStatus();
  if (!resp.model) { $('#empty').hidden = false; $('#empty').textContent = STATUS?.error ? 'Could not read NetBird: ' + STATUS.error : 'Waiting for the first sync…'; return; }
  $('#empty').hidden = true;
  const j = JSON.stringify(resp.model);
  if (j === lastJSON) return;
  const dims = D ? D.meta.w + 'x' + D.meta.h : '';
  lastJSON = j; D = resp.model;
  index(); buildTabs();
  TABS.forEach(t => { const valid = new Set(t.items().map(i => i.id)); state.sel[t.id] = (state.sel[t.id] || []).filter(id => valid.has(id)); });
  document.title = D.meta.title; $('#title').textContent = D.meta.title;
  try { localStorage.setItem('netmap.title', D.meta.title); } catch (e) { }
  renderStatic();
  applyStatus();
  if (firstLoad) { fit(); firstLoad = false; const id = nodeFromHash(); if (id) focusNode(id); }
  else if (fitted && dims !== D.meta.w + 'x' + D.meta.h) fit();
  update();
}
async function load() {
  try { const r = await fetch('api/model', { cache: 'no-store' }); if (r.ok) apply(await r.json()); else { STATUS = { ok: false, error: 'HTTP ' + r.status }; renderStatus(); } }
  catch (e) { STATUS = { ok: false, error: String(e) }; renderStatus(); }
  try { const r = await fetch('api/status', { cache: 'no-store' }); if (r.ok) { MON = await r.json(); applyStatus(); if (D) { renderTabs(); if (state.tab === 'status') renderList(focusPeers()); loadGraphs(); } } } catch (e) { }
}
$('#syncBtn').addEventListener('click', async () => {
  const b = $('#syncBtn'); b.disabled = true; b.textContent = 'Syncing…';
  try { const r = await fetch('api/sync', { method: 'POST', headers: { 'X-Netmap': '1' } }); if (r.ok) apply(await r.json()); }
  finally { b.disabled = false; b.textContent = 'Sync'; }
});
TABS = []; ['peers', 'groups', 'policies', 'networks', 'routes', 'services', 'zones', 'physical', 'flows', 'findings', 'status'].forEach(t => state.sel[t] = []);
load();
setInterval(load, 30000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) load(); });
setInterval(renderStatus, 10000);
})();

// netmap Sites view: sites around the internet, the paths between them, problems and their evidence.
// No build step; data from /api/v1/*.
(() => {
'use strict';
const C = window.NetmapCharts, esc = C.esc, fmtMs = C.fmtMs;
const $ = s => document.querySelector(s);
let S = null, T = null, CHECKS = null, checksAt = 0, range = '1d', ROUTES = null, routesAt = 0;
let MODE = (() => { try { return localStorage.getItem('netmap.mapmode') || 'sites'; } catch (e) { return 'sites'; } })();
const LAYERS = [['public', 'public'], ['mesh', 'mesh'], ['gateway', 'gateways'], ['routed', 'routed LAN']];
const ago = t => { if (!t) return '–'; const s = (Date.now() - Date.parse(t)) / 1000; return s < 90 ? Math.round(s) + ' s ago' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 172800 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' d ago'; };
const time = t => t ? new Date(t).toLocaleString([], { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' }) : '';
const stCls = st => ({ ok: 'ok', degraded: 'degraded', down: 'down' }[st] || 'unknown');
const kindState = k => k === 'down' ? 'down' : k ? 'degraded' : '';
const site = id => T?.sites?.find(s => s.id === id);
const siteLabel = id => site(id)?.label || id;
const host = id => T?.hosts?.[id];
const hostLabel = id => host(id)?.label || id;
const KIND_ICON = { down: '🔴', loss: '🟠', latency: '🟠', cert: '🔐' };
const KIND_LABEL = { anchor: 'internet', public: 'public address', mesh: 'mesh to probe', partner: 'partner probe', gateway: 'gateway (mesh)', routed: 'LAN via gateways', local: 'host (local)', backend: 'backend', service: 'service end to end', l4: 'L4 proxy port', extra: 'extra', dns: 'DNS', report: 'reports' };

// ---------- data ----------
async function get(url) { const r = await fetch(url, { cache: 'no-store' }); if (!r.ok) throw new Error(url + ': HTTP ' + r.status); return r.json(); }
async function load(force) {
  try {
    const [s, t] = await Promise.all([get('api/v1/state'), (!T || force) ? get('api/v1/topology') : Promise.resolve(T)]);
    S = s; T = t;
    for (const k of ['problems', 'probes', 'sites']) S[k] ||= [];
    for (const k of ['components', 'hosts', 'services', 'matrix', 'internet']) S[k] ||= {};
    S.problems.forEach(p => { p.explains ||= []; p.components ||= []; });
    if (force || needChecks() || Date.now() - checksAt > 60000) { CHECKS = await get('api/v1/checks'); checksAt = Date.now(); }
    if (MODE !== 'sites' && (force || !ROUTES || Date.now() - routesAt > 60000)) { ROUTES = await get('api/v1/routes'); routesAt = Date.now(); }
    renderStatus(); render();
  } catch (e) { $('#status').textContent = String(e.message || e); $('#status').classList.add('bad'); }
}
const needChecks = () => /^#(view=(services|checks)|host=|service=|cell=|site=)/.test(location.hash) && !CHECKS;
function renderStatus() {
  const silent = S.probes.filter(p => p.silent), open = S.problems.filter(p => p.state === 'open');
  const st = $('#status');
  st.classList.toggle('bad', silent.length > 0 || (S.health || []).length > 0);
  st.textContent = `${S.version} · ${S.probes.length - silent.length}/${S.probes.length} probes · ${open.length ? open.length + ' open problem' + (open.length > 1 ? 's' : '') : 'no open problems'}`;
  st.title = (S.health || []).join('; ');
}

// ---------- routing ----------
function route() {
  const h = decodeURIComponent(location.hash.slice(1)), [k, ...rest] = h.split('='), v = rest.join('=');
  return { k: k || '', v };
}
function render() {
  if (!S || !T) return;
  const r = route(), view = r.k === 'view' ? r.v : 'overview';
  document.querySelectorAll('#subnav a').forEach(a => a.classList.toggle('on', a.dataset.view === view));
  const overview = view === 'overview';
  $('#mapCard').hidden = !overview; $('#matrixCard').hidden = !overview; $('#listCard').hidden = overview;
  if (overview) { drawMap(); drawMatrix(); } else drawList(view);
  drawRight(r);
}
window.addEventListener('hashchange', () => { if (needChecks()) load(); else render(); });

// ---------- site map ----------
function siteState(sid) {
  let st = '';
  for (const [c, k] of Object.entries(S.components)) {
    const [kind, rest] = c.split(/:(.*)/);
    if ((kind === 'uplink' || kind === 'lan' || kind === 'gw') && rest === sid) st = worst(st, kindState(k));
    if (kind === 'box' && host(rest)?.site === sid) st = worst(st, kindState(k));
  }
  return st || 'ok';
}
// combining states: down beats degraded beats ok; "no data" only when nothing was measured
const RANK = { '': 0, unknown: 0, unproven: 0, ok: 1, degraded: 2, down: 3 };
const worst = (a, b) => !a || (RANK[b] || 0) > (RANK[a] || 0) ? b : a;
function uplinkState(sid) {
  const c = S.components['uplink:' + sid];
  if (c) return kindState(c);
  const inet = S.internet[sid];
  return inet ? (inet.state === 'down' || inet.state === 'degraded' ? inet.state : inet.state === 'ok' ? 'ok' : 'unknown') : 'unknown';
}
function pairState(a, b) {
  let st = '', med = [];
  for (const [f, t] of [[a, b], [b, a]]) {
    const c = S.matrix[f]?.[t]; if (!c) continue;
    st = worst(st, c.state);
    Object.values(c.layers).forEach(l => l.med && med.push(l.med));
  }
  med.sort((x, y) => x - y);
  return { st: st || '', med: med.length ? med[Math.floor(med.length / 2)] : null };
}
function drawMap() {
  const svg = $('#sitemap'), sites = S.sites.filter(s => s.probes?.length || !s.external || s.services);
  const detail = MODE !== 'sites' && ROUTES;
  const W = 860, H = detail ? 640 : Math.max(380, 140 + sites.length * 40), cx = W / 2, cy = H / 2, rx = W / 2 - 100, ry = H / 2 - 50;
  document.querySelectorAll('#mapMode button').forEach(b => b.classList.toggle('on', b.dataset.mode === MODE));
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  const pos = {};
  sites.forEach((s, i) => { const a = -Math.PI / 2 + i * 2 * Math.PI / sites.length; pos[s.id] = { x: cx + rx * Math.cos(a), y: cy + ry * Math.sin(a) }; });
  let g = '';
  const selSite = route().k === 'site' ? route().v : '';
  const probed = sites.filter(s => s.probes?.length);
  if (detail) {
    g += routeLayer(pos, cx, cy, selSite);
  } else {
  // links between sites with probes on both ends (curved away from the centre)
  for (let i = 0; i < probed.length; i++) for (let j = i + 1; j < probed.length; j++) {
    const a = pos[probed[i].id], b = pos[probed[j].id], p = pairState(probed[i].id, probed[j].id);
    const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2, dx = mx - cx, dy = my - cy, d = Math.hypot(dx, dy) || 1, bow = 55;
    const qx = mx + dx / d * bow, qy = my + dy / d * bow, path = `M${a.x} ${a.y} Q${qx} ${qy} ${b.x} ${b.y}`;
    const href = '#cell=' + probed[i].id + '~' + probed[j].id;
    g += `<g data-href="${esc(href)}"><path class="link thin c-${p.st || 'unknown'}" d="${path}"/><path class="linkhit" d="${path}"><title>${esc(probed[i].label)} ↔ ${esc(probed[j].label)}</title></path>`;
    if (p.med != null) g += `<text class="lbl" x="${(mx + qx) / 2}" y="${(my + qy) / 2}" text-anchor="middle">${esc(fmtMs(p.med))}</text>`;
    g += `</g>`;
  }
  // uplinks: site ↔ internet
  for (const s of sites) {
    const p = pos[s.id], st = s.probes?.length ? uplinkState(s.id) : 'unknown', inet = S.internet[s.id];
    g += `<g data-href="#site=${esc(s.id)}"><line class="link c-${st}" x1="${p.x}" y1="${p.y}" x2="${cx}" y2="${cy}"/><line class="linkhit" x1="${p.x}" y1="${p.y}" x2="${cx}" y2="${cy}"><title>${esc(s.label)} uplink</title></line>`;
    if (inet?.med) g += `<text class="lbl" x="${(p.x * 0.45 + cx * 0.55)}" y="${(p.y * 0.45 + cy * 0.55) - 4}" text-anchor="middle">${esc(fmtMs(inet.med))}${inet.loss > 0.5 ? ' · ' + inet.loss.toFixed(1) + '%' : ''}</text>`;
    g += `</g>`;
  }
  const anyInet = Object.values(S.internet).map(l => l.state).reduce(worst, '');
  g += `<g class="inet st-${anyInet}"><circle cx="${cx}" cy="${cy}" r="44"/><text x="${cx}" y="${cy + 4}" text-anchor="middle" class="t2">internet</text></g>`;
  }
  for (const s of sites) {
    const p = pos[s.id], w = 170, h = 64, st = s.probes?.length ? siteState(s.id) : 'ok';
    const sub1 = s.probes?.length ? `${s.probes.length} probe${s.probes.length > 1 ? 's' : ''}${s.hosts_all ? ` · ${s.hosts_up}/${s.hosts_all} hosts` : ''}` : 'no probe';
    const sub2 = [s.services ? s.services + ' services' : '', s.off ? s.off + ' off' : '', s.public_ip || s.public_name || ''].filter(Boolean).join(' · ');
    g += `<g class="site${s.external ? ' ext' : ''} st-${st}${selSite === s.id ? ' sel' : ''}" data-href="#site=${esc(s.id)}"><rect x="${p.x - w / 2}" y="${p.y - h / 2}" width="${w}" height="${h}" rx="10"/>` +
      `<text class="t1" x="${p.x}" y="${p.y - 10}" text-anchor="middle">${esc(s.label)}</text><text class="t2" x="${p.x}" y="${p.y + 7}" text-anchor="middle">${esc(sub1)}</text>` +
      `<text class="t2" x="${p.x}" y="${p.y + 22}" text-anchor="middle">${esc(sub2.slice(0, 34))}</text></g>`;
  }
  svg.innerHTML = g;
  $('#mapNote').textContent = detail ? (selSite ? `routes from ${siteLabel(selSite)} (arrows point to the target) · click Overview for all sites` : 'overview: each site\'s way out (the part all its routes share), then the transit between sites · from traceroutes, outbound; a relayed NetBird tunnel goes via the relay · click a site for its full routes')
    : MODE !== 'sites' ? 'loading routes…' : 'click a site, a line or a matrix cell';
}

// ---------- probable routes (traceroutes of the probes) ----------
const isPriv = ip => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|169\.254\.)/.test(ip || '');
function provider(h) { // registrable domain of a hop's reverse-DNS name ("core-backbone.net"), '' without one
  if (!h.name) return '';
  const p = h.name.toLowerCase().replace(/\.$/, '').split('.');
  if (p.length < 2) return '';
  const two = p[p.length - 1].length === 2 && ['co', 'com', 'net', 'org', 'ac', 'gv', 'or', 'ne'].includes(p[p.length - 2]);
  return p.slice(two ? -3 : -2).join('.');
}
// Each source site's routes form a tree: they share their first hops and branch toward their targets. Every node
// sits on the straight line from its site toward the targets of the routes through it, at the share of the way
// its routes have come – so chains run straight and branch where routes part. Trees of different sites are kept
// apart (a router two sites share appears in both; hover tells).
const ip4 = a => a.split('.').reduce((n, o) => n * 256 + (+o), 0);
function inRanges(ip, ranges) {
  if (!ip || !/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return false;
  return (ranges || []).some(c => { const [net, bits] = c.split('/'); const m = bits == null ? 32 : +bits; const span = 2 ** (32 - m); return Math.floor(ip4(ip) / span) === Math.floor(ip4(net) / span); });
}
// routeSeq: a route as a list of nodes – networks (Routes) or routers (Hops) – without the target itself; routers
// inside the source's or the target's own LAN (their routers) belong to the site box.
function routeSeq(r) {
  const seq = [];
  let prov = '';
  const own = (site(r.from)?.ranges || []).concat(r.to ? site(r.to)?.ranges || [] : []);
  const hops = r.hops.filter(h => h.ip && !inRanges(h.ip, own));
  hops.forEach((h, i) => {
    if (r.reached && i === hops.length - 1) return; // the target itself is the end node
    let key, label;
    if (MODE === 'hops') { key = h.ip; label = h.name ? h.name.split('.').slice(0, 2).join('.') : h.ip; }
    else {
      if (isPriv(h.ip)) return; // a site LAN or a provider's inside: belongs to the networks around it
      const pv = provider(h);
      if (pv) prov = pv; else if (!prov) prov = h.ip; // unnamed routers belong to the network before them
      key = prov; label = prov;
    }
    if (seq.length && seq[seq.length - 1].key === key) { seq[seq.length - 1].hops.push(h); return; }
    seq.push({ key, label, hops: [h] });
  });
  return seq;
}

// The overview (no site selected): the routes split into what they share. A site's way out = the nodes every one
// of its routes begins with; between two sites = what is left of their route once both ways out are taken away
// (the transit in between), one corridor per pair. Drawn: site → way out → internet, and corridors between the
// ends of two sites' ways out.
// where a line from a site's centre in direction (dx, dy) leaves its box (170 × 64) – plus a little air
function boxEdge(c, dx, dy, air = 6) {
  const d = Math.hypot(dx, dy) || 1, ux = dx / d, uy = dy / d;
  const t = Math.min(Math.abs(ux) > 1e-6 ? (85 + air) / Math.abs(ux) : Infinity, Math.abs(uy) > 1e-6 ? (32 + air) / Math.abs(uy) : Infinity);
  return { x: c.x + ux * t, y: c.y + uy * t };
}
const distSeg = (p, a, b) => {
  const vx = b.x - a.x, vy = b.y - a.y, l = vx * vx + vy * vy || 1, t = Math.max(0, Math.min(1, ((p.x - a.x) * vx + (p.y - a.y) * vy) / l));
  return Math.hypot(p.x - a.x - vx * t, p.y - a.y - vy * t);
};
const distPoly = (p, pts) => { let m = Infinity; for (let i = 0; i + 1 < pts.length; i++) m = Math.min(m, distSeg(p, pts[i], pts[i + 1])); return m; };
const routeDefs = '<defs><marker id="rarrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" orient="auto"><path d="M1 1L9 5L1 9" fill="none" stroke="context-stroke" stroke-width="1.6"/></marker></defs>';
// a line with an outline in the background colour under it: where two lines cross, one passes over the other
const haloLine = (a, b, w, cls = '', extra = '') => `<line class="rhalo" x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" stroke-width="${(+w + 5).toFixed(1)}"/><line class="redge${cls}" x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" stroke-width="${w}"${extra}/>`;

function routeOverview(pos, cx, cy) {
  const bySite = {};
  for (const r of ROUTES) if (pos[r.from]) (bySite[r.from] ||= []).push({ r, seq: routeSeq(r) });
  const exit = {};
  for (const [s, list] of Object.entries(bySite)) {
    let pre = list[0].seq.map(e => e.key);
    for (const { seq } of list) { let i = 0; while (i < pre.length && i < seq.length && seq[i].key === pre[i]) i++; pre = pre.slice(0, i); }
    exit[s] = pre;
  }
  const info = new Map();
  const note = (id, label, hops, rid) => {
    let n = info.get(id);
    if (!n) { n = { label, ips: new Set(), names: new Set(), rtt: Infinity, routes: new Set() }; info.set(id, n); }
    hops.forEach(h => { n.ips.add(h.ip); if (h.name) n.names.add(h.name); if (h.rtt) n.rtt = Math.min(n.rtt, h.rtt); });
    n.routes.add(rid);
  };
  const lines = []; // {owner, pts} – every drawn line, to keep other nodes off it
  const N = []; // nodes: {id, owner, place(t) → point, t, lo, hi}
  const clear = (p, owner, self) => {
    for (const l of lines) if (l.owner !== owner && distPoly(p, l.pts) < 13) return false;
    for (const n of N) if (n !== self && n.p && Math.hypot(n.p.x - p.x, n.p.y - p.y) < 22) return false;
    return Math.hypot(p.x - cx, p.y - cy) > 54;
  };
  // ways out: from the box edge toward the internet hub
  const exitLine = {};
  for (const [s, keys] of Object.entries(exit)) {
    const o = pos[s], S = boxEdge(o, cx - o.x, cy - o.y), d = Math.hypot(cx - S.x, cy - S.y) || 1;
    const H = { x: cx + (S.x - cx) * 48 / d, y: cy + (S.y - cy) * 48 / d };
    exitLine[s] = { S, H };
    lines.push({ owner: 'x:' + s, pts: [S, H] });
    keys.forEach((k, i) => {
      const id = 'x:' + s + ':' + k;
      for (const { r, seq } of bySite[s]) { const e = seq[i]; if (e) note(id, e.label, e.hops, `${r.probe} → ${r.anchor || siteLabel(r.to)}`); }
      N.push({ id, owner: 'x:' + s, site: s, idx: i, place: t => ({ x: S.x + (H.x - S.x) * t, y: S.y + (H.y - S.y) * t }), t: 0.75 * (i + 1) / (keys.length + 1) });
    });
  }
  // a node slides along its own line to the nearest spot clear of other lines and nodes (keeping its order)
  const settle = list => {
    for (const n of list) {
      const prev = N.find(m => m.owner === n.owner && m.idx === n.idx - 1), next = N.find(m => m.owner === n.owner && m.idx === n.idx + 1);
      const lo = Math.max(0.06, prev ? prev.t + 0.05 : 0), hi = Math.min(n.hi ?? 0.85, next ? next.t - 0.05 : 1);
      let best = n.t;
      for (let k = 0; k <= 16; k++) {
        const cand = [n.t + k * 0.02, n.t - k * 0.02].filter(t => t >= lo && t <= hi);
        const ok = cand.find(t => clear(n.place(t), n.owner, n));
        if (ok != null) { best = ok; break; }
      }
      n.t = best; n.p = n.place(best);
    }
  };
  N.forEach(n => { n.p = n.place(n.t); });
  settle(N);
  const exitEnd = s => { const xs = N.filter(n => n.site === s && n.owner === 'x:' + s); return xs.length ? xs[xs.length - 1].p : exitLine[s].S; };
  // corridors between sites: a curve bowing away from the centre, the bow chosen so it misses other nodes
  const sites = Object.keys(bySite).sort();
  const corridors = [];
  for (let i = 0; i < sites.length; i++) for (let j = i + 1; j < sites.length; j++) {
    const a = sites[i], b = sites[j];
    const middle = (from, to) => {
      const x = bySite[from].find(e => e.r.to === to);
      if (!x) return null;
      let seq = x.seq.slice(exit[from].length);
      const back = new Set(exit[to]);
      while (seq.length && back.has(seq[seq.length - 1].key)) seq = seq.slice(0, -1);
      return { seq, r: x.r };
    };
    const ab = middle(a, b), ba = middle(b, a);
    const m = ab || (ba && { seq: ba.seq.slice().reverse(), r: ba.r });
    if (!m) continue;
    const same = ab && ba && ab.seq.map(e => e.key).join() === ba.seq.map(e => e.key).reverse().join();
    const A = exitEnd(a), B = exitEnd(b), mx = (A.x + B.x) / 2, my = (A.y + B.y) / 2;
    let nx = mx - cx, ny = my - cy, nd = Math.hypot(nx, ny);
    if (nd < 40) { nx = -(B.y - A.y); ny = B.x - A.x; nd = Math.hypot(nx, ny) || 1; }
    const curve = bow => {
      const C = { x: mx + nx / nd * bow, y: my + ny / nd * bow };
      const at = t => ({ x: (1 - t) * (1 - t) * A.x + 2 * (1 - t) * t * C.x + t * t * B.x, y: (1 - t) * (1 - t) * A.y + 2 * (1 - t) * t * C.y + t * t * B.y });
      const pts = Array.from({ length: 41 }, (_, k) => at(k / 40));
      return { C, at, pts };
    };
    let cv = null;
    for (const bow of [140, 110, 175, 85, 210, 60, 250]) {
      const c = curve(bow);
      const hits = N.filter(n => n.p && n.p !== A && n.p !== B && distPoly(n.p, c.pts) < 13).length + (c.pts.some(p => Math.hypot(p.x - cx, p.y - cy) < 50) ? 1 : 0);
      if (!cv || hits < cv.hits) cv = { ...c, hits };
      if (hits === 0) break;
    }
    const owner = 'c:' + a + ':' + b;
    lines.push({ owner, pts: cv.pts, ends: [A, B] });
    corridors.push({ a, b, A, B, cv, empty: !m.seq.length });
    m.seq.forEach((e, k) => {
      const id = owner + ':' + e.key;
      note(id, e.label, e.hops, `${siteLabel(a)} ↔ ${siteLabel(b)}${ab && ba ? (same ? ' (both directions)' : ' (the way back differs)') : ' (one direction measured)'}`);
      const t = (k + 1) / (m.seq.length + 1);
      N.push({ id, owner, idx: k, place: cv.at, t, p: cv.at(t), hi: 0.94 });
    });
  }
  const cnodes = N.filter(n => n.owner.startsWith('c:'));
  cnodes.forEach(n => { n.p = n.place(n.t); });
  settle(cnodes);
  // a way-out node a corridor now runs over slides along its own line too (its last node anchors corridors: stays)
  settle(N.filter(n => n.owner.startsWith('x:') && N.some(m => m.owner === n.owner && m.idx === n.idx + 1)));
  // draw: lines (each with its outline), then nodes
  let g = routeDefs;
  for (const s of Object.keys(exitLine)) {
    const { S, H } = exitLine[s];
    g += haloLine(S, H, 2.5, '', ' marker-end="url(#rarrow)"');
  }
  for (const c of corridors) {
    const d = `M${c.A.x.toFixed(1)} ${c.A.y.toFixed(1)} Q${c.cv.C.x.toFixed(1)} ${c.cv.C.y.toFixed(1)} ${c.B.x.toFixed(1)} ${c.B.y.toFixed(1)}`;
    g += `<path class="rhalo" d="${d}" stroke-width="6.6"/><path class="redge" d="${d}" stroke-width="1.6"><title>${esc(siteLabel(c.a))} ↔ ${esc(siteLabel(c.b))}${c.empty ? ': their ways out meet directly' : ''}</title></path>`;
  }
  for (const n of N) {
    const v = info.get(n.id); if (!v || !n.p) continue;
    const corridor = n.owner.startsWith('c:'), p = n.p;
    const tip = [v.label + (corridor ? ' (between sites)' : ' (way out)'), [...v.ips].slice(0, 6).join(', '), [...v.names].slice(0, 3).join(', '),
      v.rtt < Infinity ? 'fastest answer ' + fmtMs(v.rtt) : '', [...v.routes].slice(0, 6).join('; ') + (v.routes.size > 6 ? ' …' : '')].filter(Boolean).join('\n');
    g += `<g class="rnode${corridor ? '' : ' shared'}"><circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="5"><title>${esc(tip)}</title></circle>` +
      `<text class="rlbl${corridor ? '' : ' strong'}" x="${p.x.toFixed(1)}" y="${(p.y - 9).toFixed(1)}" text-anchor="middle">${esc(v.label.slice(0, 22))}</text></g>`;
  }
  g += `<g class="inet"><circle cx="${cx}" cy="${cy}" r="44"/><text x="${cx}" y="${cy + 4}" text-anchor="middle" class="t2">internet</text></g>`;
  return g;
}

function routeLayer(pos, cx, cy, onlySite) {
  if (!onlySite) return routeOverview(pos, cx, cy);
  const anchors = [...new Set(ROUTES.filter(r => r.anchor).map(r => r.anchor))].sort();
  const apos = {};
  anchors.forEach((a, i) => { const ang = -Math.PI / 2 + i * 2 * Math.PI / Math.max(1, anchors.length); apos[a] = { x: cx + 40 * Math.cos(ang), y: cy + 40 * Math.sin(ang) }; });
  const nodes = new Map(), edges = new Map();
  const labelAll = !!onlySite; // all sites at once: only branch points named (hover tells the rest)
  for (const r of ROUTES) {
    if (onlySite && r.from !== onlySite) continue;
    const src = pos[r.from], dst = r.anchor ? apos[r.anchor] : pos[r.to];
    if (!src || !dst) continue;
    const rid = `${r.probe} → ${r.anchor || siteLabel(r.to)}`;
    const seq = routeSeq(r);
    // insert into the site's tree: a node is identified by its site and the keys leading to it
    let parent = 'site:' + r.from, path = r.from;
    seq.forEach((e, i) => {
      path += '\u0000' + e.key;
      let n = nodes.get(path);
      if (!n) { n = { id: path, label: e.label, ips: new Set(), names: new Set(), rtt: Infinity, routes: new Set(), src, fsum: 0, dx: 0, dy: 0, k: 0, kids: new Set() }; nodes.set(path, n); }
      e.hops.forEach(h => { n.ips.add(h.ip); if (h.name) n.names.add(h.name); if (h.rtt) n.rtt = Math.min(n.rtt, h.rtt); });
      n.routes.add(rid); n.fsum += (i + 1) / (seq.length + 1); n.dx += dst.x; n.dy += dst.y; n.k++;
      const pn = nodes.get(parent); if (pn) pn.kids.add(path);
      const ek = parent + '\u0001' + path, ed = edges.get(ek) || { a: parent, b: path, n: 0, end: false };
      ed.n++; edges.set(ek, ed);
      parent = path;
    });
    const end = r.anchor ? 'anchor:' + r.anchor : 'site:' + r.to;
    const ek = parent + '\u0001' + end, ed = edges.get(ek) || { a: parent, b: end, n: 0, end: true };
    ed.n++; edges.set(ek, ed);
  }
  for (const n of nodes.values()) {
    const f = n.fsum / n.k, tx = n.dx / n.k, ty = n.dy / n.k, d = Math.hypot(tx - n.src.x, ty - n.src.y) || 1;
    // from where the line leaves the site's box (not its centre: the first hops would hide under it)
    const S = boxEdge(n.src, tx - n.src.x, ty - n.src.y, 10), vx = tx - S.x, vy = ty - S.y;
    // right of the direction of travel (two lanes: A → B and B → A don't lie on each other); labels further right
    n.px = -(ty - n.src.y) / d; n.py = (tx - n.src.x) / d;
    n.x = S.x + vx * f * 0.92 + n.px * 7; n.y = S.y + vy * f * 0.92 + n.py * 7;
  }
  const at = id => id.startsWith('site:') ? pos[id.slice(5)] : id.startsWith('anchor:') ? apos[id.slice(7)] : nodes.get(id);
  let g = routeDefs;
  for (const e of edges.values()) {
    let a = at(e.a), b = at(e.b); if (!a || !b) continue;
    if (e.a.startsWith('site:')) a = boxEdge(a, b.x - a.x, b.y - a.y, 0); // leave the box at its edge
    if (e.end) { // stop at the target's box edge, or short of an anchor, so the arrow shows
      if (e.b.startsWith('site:')) b = boxEdge(b, a.x - b.x, a.y - b.y, 2);
      else { const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1; b = { x: b.x - dx / d * 9, y: b.y - dy / d * 9 }; }
    }
    g += haloLine(a, b, (1 + Math.log2(e.n)).toFixed(1), onlySite ? ' mine' : '', e.end ? ' marker-end="url(#rarrow)"' : '');
  }
  for (const a of anchors) {
    const p = apos[a];
    g += `<g class="rnode anchor"><circle cx="${p.x}" cy="${p.y}" r="6"><title>${esc(a)} (internet anchor)</title></circle><text class="rlbl strong" x="${p.x}" y="${p.y + 17}" text-anchor="middle">${esc(a)}</text></g>`;
  }
  const placed = []; // label boxes drawn so far: a label that would overlap one tries the other side, else stays hidden
  const fits = (x, y, w, anchor) => {
    const x0 = anchor === 'middle' ? x - w / 2 : anchor === 'end' ? x - w : x, box = { x0, x1: x0 + w, y0: y - 10, y1: y + 2 };
    if (placed.some(b => box.x0 < b.x1 && box.x1 > b.x0 && box.y0 < b.y1 && box.y1 > b.y0)) return false;
    placed.push(box);
    return true;
  };
  for (const n of [...nodes.values()].sort((a, b) => b.kids.size - a.kids.size || b.routes.size - a.routes.size)) {
    const branch = n.kids.size > 1, tip = [n.label, [...n.ips].slice(0, 6).join(', ') + (n.ips.size > 6 ? ' …' : ''), [...n.names].slice(0, 3).join(', '),
      n.rtt < Infinity ? 'fastest answer ' + fmtMs(n.rtt) : '', 'on ' + n.routes.size + ' route' + (n.routes.size > 1 ? 's' : '') + ': ' + [...n.routes].slice(0, 8).join('; ') + (n.routes.size > 8 ? ' …' : '')].filter(Boolean).join('\n');
    g += `<g class="rnode${branch ? ' shared' : ''}"><circle cx="${n.x.toFixed(1)}" cy="${n.y.toFixed(1)}" r="${MODE === 'hops' ? 4 : 5}"><title>${esc(tip)}</title></circle>`;
    if (labelAll || branch) {
      const text = n.label.slice(0, 24), w = text.length * 5.6;
      for (const side of [1, -1]) {
        const px = n.px * side, py = n.py * side, anchor = Math.abs(px) < 0.35 ? 'middle' : px > 0 ? 'start' : 'end';
        const lx = n.x + px * 9, ly = n.y + py * 9 + 3.5 + (anchor === 'middle' ? py * 4 : 0);
        if (fits(lx, ly, w, anchor)) { g += `<text class="rlbl${branch ? ' strong' : ''}" x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" text-anchor="${anchor}">${esc(text)}</text>`; break; }
      }
    }
    g += `</g>`;
  }
  return g;
}
$('#mapMode').addEventListener('click', e => {
  const b = e.target.closest('[data-mode]'); if (!b) return;
  MODE = b.dataset.mode;
  try { localStorage.setItem('netmap.mapmode', MODE); } catch (err) { }
  if (MODE !== 'sites' && !ROUTES) load(); else drawMap();
});
$('#sitemap').addEventListener('click', e => {
  const g = e.target.closest('[data-href]'); if (!g) return;
  // clicking the selected site again unselects it (back to the overview)
  location.hash = decodeURIComponent(location.hash) === g.dataset.href && g.dataset.href.startsWith('#site=') ? '' : g.dataset.href;
});

// ---------- matrix ----------
function drawMatrix() {
  const sites = S.sites.filter(s => s.probes?.length), cols = S.sites.filter(s => s.probes?.length || (!s.external));
  let h = `<table class="mx"><tr><th></th>${cols.map(s => `<th>${esc(s.label)}</th>`).join('')}<th>Internet</th></tr>`;
  for (const f of sites) {
    h += `<tr><th>${esc(f.label)}</th>`;
    for (const t of cols) {
      if (t.id === f.id) { h += `<td class="self"></td>`; continue; }
      const c = S.matrix[f.id]?.[t.id];
      if (!c) { h += `<td class="cell st-unknown" data-href="#cell=${esc(f.id + '~' + t.id)}"><span class="muted">–</span></td>`; continue; }
      const meds = Object.values(c.layers).map(l => l.med).filter(Boolean).sort((a, b) => a - b), loss = Math.max(...Object.values(c.layers).map(l => l.loss || 0));
      h += `<td class="cell st-${c.state}" data-href="#cell=${esc(f.id + '~' + t.id)}" title="${esc(LAYERS.map(([k, n]) => n + ': ' + (c.layers[k]?.state || '–')).join('\n'))}"><div class="bars">${LAYERS.map(([k]) => `<i class="bg-${c.layers[k]?.state || ''}" style="${c.layers[k] ? '' : 'opacity:.25'}"></i>`).join('')}</div>` +
        `<span class="cellv">${meds.length ? esc(fmtMs(meds[Math.floor(meds.length / 2)])) : ''}${loss > 0.5 ? ' · ' + loss.toFixed(1) + '%' : ''}</span></td>`;
    }
    const inet = S.internet[f.id];
    h += inet ? `<td class="cell st-${inet.state}" data-href="#site=${esc(f.id)}"><div class="bars"><i class="bg-${inet.state}"></i></div><span class="cellv">${inet.med ? esc(fmtMs(inet.med)) : ''}${inet.loss > 0.5 ? ' · ' + inet.loss.toFixed(1) + '%' : ''}</span></td>` : '<td class="cell st-unknown"></td>';
    h += `</tr>`;
  }
  $('#matrix').innerHTML = sites.length ? h + '</table>' : '<div class="empty-note">No probe has reported yet.</div>';
}
$('#matrix').addEventListener('click', e => { const td = e.target.closest('[data-href]'); if (td) location.hash = td.dataset.href; });

// ---------- right panel ----------
function problemCard(p) {
  const open = p.state !== 'closed';
  return `<div class="prob k-${esc(p.kind)}${open ? '' : ' closed'}" data-href="#problem=${p.id}"><div class="pt">${KIND_ICON[p.kind] || ''} ${esc(p.title)}` +
    `<span class="tag ${esc(p.state)}">${esc(p.state === 'closed' && p.outcome ? p.outcome : p.state)}</span>${p.silent ? '<span class="tag silent">not notified</span>' : ''}${p.routes?.length ? '<span class="tag">route changed</span>' : ''}</div>` +
    `<div class="ps">${open ? 'since ' + time(p.first_seen) : time(p.first_seen) + ' – ' + time(p.closed).split(', ').pop()} · ${p.explains.length} paths${p.from?.length ? ' · seen from ' + esc(p.from.join(', ')) : ''}</div></div>`;
}
function overviewPanel() {
  const cur = S.problems.filter(p => p.state !== 'closed'), past = S.problems.filter(p => p.state === 'closed');
  let h = (S.health || []).length ? `<div class="banner">Monitoring itself: ${esc(S.health.join('; '))}</div>` : '';
  h += `<h2>Problems</h2>`;
  h += cur.length ? `<div class="plist">${cur.map(problemCard).join('')}</div>` : `<div class="ok-banner">Everything measured looks normal.</div>`;
  if (past.length) h += `<h3>Resolved in the last 24 h</h3><div class="plist">${past.slice(0, 10).map(problemCard).join('')}</div>`;
  h += `<h3>Probes</h3><table class="lst"><tr><th>probe</th><th>site</th><th>last report</th><th>checks</th></tr>` +
    S.probes.map(p => `<tr><td><span class="dot bg-${p.silent ? 'down' : 'ok'}"></span>${esc(p.name)}${p.brain ? ' <span class="muted">(brain)</span>' : ''}</td><td>${esc(siteLabel(p.site) || '–')}</td><td>${p.brain ? 'built in' : esc(ago(p.last_seen))}</td><td>${p.tasks || 0}</td></tr>`).join('') + `</table>`;
  return h;
}
async function problemPanel(id) {
  let p = S.problems.find(x => String(x.id) === id);
  if (!p) { const all = await get('api/v1/problems?days=30'); p = all.find(x => String(x.id) === id); }
  if (!p) return `<h2>Problem #${esc(id)}</h2><div class="empty-note">Not found (older than 30 days?).</div>`;
  let h = `<div class="muted"><a class="lnk" href="#">← overview</a></div><h2>${KIND_ICON[p.kind] || ''} ${esc(p.title)}</h2>`;
  h += `<dl class="kv"><dt>state</dt><dd>${esc(p.state)}${p.outcome ? ' · ' + esc(p.outcome) : ''}${p.silent ? ' (not notified)' : ''}</dd><dt>first seen</dt><dd>${time(p.first_seen)}</dd>` +
    (p.opened ? `<dt>opened</dt><dd>${time(p.opened)}</dd>` : '') + (p.closed ? `<dt>closed</dt><dd>${time(p.closed)}</dd>` : `<dt>last seen</dt><dd>${ago(p.last_seen)}</dd>`) +
    `<dt>seen from</dt><dd>${esc((p.from || []).join(', ') || '–')}</dd></dl>`;
  h += `<h3>Cause${p.components.length > 1 ? ' (one of these – nothing measured can tell them apart)' : ''}</h3><ul class="ev">${p.components.map(c => `<li>${esc(p.labels?.[c] || c)} <span class="muted mono">${esc(c)}</span></li>`).join('')}</ul>`;
  if (p.routes?.length) h += `<h3>Route changes around its start</h3><ul class="ev">${p.routes.map(e => `<li>${esc(e)}</li>`).join('')}</ul>`;
  const ev = (p.evidence || []).filter(e => !(p.routes || []).includes(e));
  if (ev.length) h += `<h3>Evidence</h3><ul class="ev">${ev.map(e => `<li>${esc(e)}</li>`).join('')}</ul>`;
  h += `<h3>Failing paths (${p.explains.length})</h3><ul class="ev">${p.explains.slice(0, 60).map(k => `<li><a class="lnk" href="#check=${encodeURIComponent(k)}">${esc(k.replace('|', ' · from '))}</a></li>`).join('')}</ul>`;
  h += `<h3>Silence</h3><div class="filters">${p.components.map(c => `<button class="small" data-mute="${esc(c)}">mute ${esc((p.labels?.[c] || c).slice(0, 40))} 24 h</button>`).join('')}</div>`;
  return h;
}
async function checkPanel(key) {
  let d;
  try { d = await get('api/v1/check?key=' + encodeURIComponent(key)); } catch (e) { return `<div class="empty-note">No such check.</div>`; }
  const v = d.verdict || {};
  let h = `<div class="muted"><a class="lnk" data-back="1">← back</a></div><h2>${esc(d.name)}</h2>`;
  h += `<div class="muted">${esc(KIND_LABEL[d.kind] || d.kind)} · ${esc(d.kind === 'report' ? '' : (d.check_kind || '') + ' ')}${esc(d.target || '')}${d.port ? ':' + d.port : ''} · from ${esc(d.probe)} (${esc(siteLabel(d.from))}) · every ${d.interval} s</div>`;
  h += `<h3>State</h3><div><span class="dot bg-${stCls(v.state)}"></span>${esc(v.state || 'unknown')}${v.med ? ' · median ' + esc(fmtMs(v.med)) : ''}${v.base ? ' (normal ' + esc(fmtMs(v.base)) + ')' : ''}${v.loss_pct ? ' · ' + v.loss_pct.toFixed(1) + ' % loss' : ''}${v.err ? ' · ' + esc(v.err) : ''}</div>`;
  h += `<h3>Path</h3><div class="chain">${d.path.map((c, i) => (i ? '<span class="ar">→</span>' : '') + `<span class="cp k-${esc(d.states[c] || '')}" title="${esc(c)}">${esc(d.labels[c] || c)}</span>`).join('')}</div>`;
  if (d.cert) h += `<div class="muted">certificate valid until ${esc(d.cert.slice(0, 10))}</div>`;
  if (d.kind !== 'report') h += `<h3>History</h3><div class="ranges">${['3h', '1d', '7d', '30d', '180d'].map(r => `<button data-range="${r}" class="${r === range ? 'on' : ''}">${r}</button>`).join('')}</div><div id="graph" data-key="${esc(key)}"><div class="muted">loading…</div></div>`;
  if (d.recent?.length) {
    h += `<h3>Last results</h3><table class="lst"><tr><th>time</th><th>result</th></tr>` + d.recent.slice(-10).reverse().map(o => `<tr><td>${esc(new Date(o.t).toLocaleTimeString())}</td><td><span class="dot bg-${o.ok ? 'ok' : 'down'}"></span>${o.ok ? esc(fmtMs(o.med)) + (o.sent > 1 ? ` · ${o.recv}/${o.sent}` : '') + (o.status ? ' · HTTP ' + o.status : '') : esc(o.err || 'no answer')}</td></tr>`).join('') + `</table>`;
  }
  if (d.routes?.length) {
    const last = d.routes[d.routes.length - 1];
    h += `<h3>Route (since ${time(last.first)}${d.routes.length > 1 ? `, ${d.routes.length - 1} earlier` : ''})</h3><div class="hops">${last.hops.map(x => `${String(x.ttl).padStart(2)}  ${x.ip ? esc(x.ip) + (x.rtt ? '  ' + x.rtt.toFixed(1) + ' ms' : '') + (x.name ? '  ' + esc(x.name) : '') : '*'}`).join('<br>')}</div>`;
    if (d.routes.length > 1) h += `<details><summary class="muted">earlier routes</summary>${d.routes.slice(0, -1).reverse().map(r => `<div class="muted" style="margin-top:6px">${time(r.first)} – ${time(r.last)}</div><div class="hops">${r.hops.map(x => esc(x.ip || '*')).join(' → ')}</div>`).join('')}</details>`;
  }
  return h;
}
async function drawGraph() {
  const div = $('#graph'); if (!div) return;
  const key = div.dataset.key, r = range;
  const d = await get(`api/v1/series?key=${encodeURIComponent(key)}&range=${r}`).catch(() => null);
  if (!div.isConnected || r !== range) return;
  const lat = C.latencySVG(d, 380, 150, { range: r }), loss = C.lossSVG(d, 380, 50, { range: r });
  div.innerHTML = lat ? lat.replace('<svg ', '<svg class="gsvg" ') + (loss ? loss.replace('<svg ', '<svg class="gsvg" ') : '') : '<div class="muted">no data yet</div>';
}
const checksOf = f => (CHECKS || []).filter(f);
function checkRows(list, cols) {
  if (!list.length) return '<div class="empty-note">none</div>';
  return `<table class="lst"><tr>${cols.map(c => `<th>${c[0]}</th>`).join('')}</tr>` + list.map(c => `<tr class="row" data-href="#check=${encodeURIComponent(c.key)}">${cols.map(col => `<td>${col[1](c)}</td>`).join('')}</tr>`).join('') + '</table>';
}
const vState = c => `<span class="dot bg-${stCls(c.verdict?.state)}"></span>${esc(c.verdict?.state || 'unknown')}`;
const vVal = c => c.verdict?.med ? esc(fmtMs(c.verdict.med)) + (c.verdict.loss_pct > 0.5 ? ' · ' + c.verdict.loss_pct.toFixed(1) + '%' : '') : (c.verdict?.err ? `<span class="muted">${esc(c.verdict.err.slice(0, 50))}</span>` : '');
function sitePanel(id) {
  const s = site(id), sv = S.sites.find(x => x.id === id);
  if (!s) return `<div class="empty-note">Unknown site.</div>`;
  let h = `<div class="muted"><a class="lnk" href="#">← overview</a></div><h2>${esc(s.label)}</h2><dl class="kv">` +
    (s.public_ip || s.public_name ? `<dt>public</dt><dd>${esc([s.public_ip, s.public_name].filter(Boolean).join(' · '))}</dd>` : '') +
    (s.router ? `<dt>router</dt><dd>${esc(hostLabel(s.router))}</dd>` : '') + (s.gateways?.length ? `<dt>gateways</dt><dd>${esc(s.gateways.map(hostLabel).join(', '))}</dd>` : '') +
    (s.ranges?.length ? `<dt>LAN</dt><dd>${esc(s.ranges.join(', '))}</dd>` : '') + `<dt>probes</dt><dd>${esc((sv?.probes || []).join(', ') || 'none')}</dd></dl>`;
  const probs = S.problems.filter(p => p.state !== 'closed' && p.components.some(c => c.endsWith(':' + id) || c.includes(id + '~') || c.includes('~' + id) || host(c.split(':')[1])?.site === id));
  if (probs.length) h += `<h3>Problems here</h3><div class="plist">${probs.map(problemCard).join('')}</div>`;
  const inet = S.internet[id];
  if (inet) h += `<h3>Internet from here</h3><div><span class="dot bg-${stCls(inet.state)}"></span>${esc(inet.state)} · ${inet.med ? esc(fmtMs(inet.med)) : '–'} median to ${inet.n} anchor paths</div>`;
  // hosts by role
  const hosts = Object.values(T.hosts || {}).filter(x => x.site === id && x.role !== 'client' && x.role !== 'ignore').sort((a, b) => a.label.localeCompare(b.label));
  h += `<h3>Hosts</h3><table class="lst"><tr><th>host</th><th>address</th><th>state</th></tr>` + hosts.map(x => {
    const st = x.off ? 'off' : S.hosts[x.id] || (x.address ? 'unknown' : '');
    return `<tr class="row" data-href="#host=${esc(x.id)}"><td>${esc(x.label)}${x.role === 'intermittent' ? ' <span class="muted">(may be off)</span>' : ''}${x.gateway ? ' <span class="muted">(gateway)</span>' : ''}</td><td class="mono">${esc(x.address || x.mesh_ip || '')}</td><td>${st ? `<span class="dot bg-${stCls(st)}"></span>${esc(st)}` : '<span class="muted">not checked</span>'}</td></tr>`;
  }).join('') + `</table>`;
  if (CHECKS) {
    h += `<h3>Paths from here to other sites</h3>` + checkRows(checksOf(c => c.from === id && ['public', 'mesh', 'gateway', 'routed', 'anchor'].includes(c.kind)).sort((a, b) => (a.to || '').localeCompare(b.to || '') || a.key.localeCompare(b.key)),
      [['check', c => esc(c.name)], ['probe', c => esc(c.probe)], ['state', vState], ['', vVal]]);
  }
  return h;
}
function cellPanel(v) {
  const [a, b] = v.split('~');
  let h = `<div class="muted"><a class="lnk" href="#">← overview</a></div><h2>${esc(siteLabel(a))} ↔ ${esc(siteLabel(b))}</h2>`;
  for (const [f, t] of [[a, b], [b, a]]) {
    const list = checksOf(c => c.from === f && c.to === t && ['public', 'mesh', 'gateway', 'routed', 'l4'].includes(c.kind));
    h += `<h3>${esc(siteLabel(f))} → ${esc(siteLabel(t))}</h3>` + checkRows(list, [['check', c => esc(c.name)], ['kind', c => esc(KIND_LABEL[c.kind] || c.kind)], ['probe', c => esc(c.probe)], ['state', vState], ['', vVal]]);
  }
  return h;
}
function hostPanel(id) {
  const x = host(id);
  let h = `<div class="muted"><a class="lnk" href="#site=${esc(x?.site || '')}">← ${esc(siteLabel(x?.site) || 'site')}</a></div><h2>${esc(x?.label || id)}</h2>`;
  if (x) h += `<dl class="kv"><dt>site</dt><dd>${esc(siteLabel(x.site) || 'internet')}</dd><dt>role</dt><dd>${esc(x.role)}${x.off ? ' · stopped' : ''}</dd>` +
    (x.address ? `<dt>address</dt><dd class="mono">${esc(x.address)}</dd>` : '') + (x.mesh_ip ? `<dt>mesh</dt><dd class="mono">${esc(x.mesh_ip)}</dd>` : '') +
    (x.kind === 'peer' ? `<dt>NetBird</dt><dd>${x.online ? 'connected' : 'disconnected'}</dd>` : '') + `</dl><div class="muted"><a class="lnk" href="config#node=${encodeURIComponent(id)}">show on the config map →</a></div>`;
  const list = checksOf(c => c.kind !== 'report' && (c.subject === id || c.path.includes('box:' + id) && ['local', 'backend', 'routed', 'gateway'].includes(c.kind)));
  h += `<h3>Checks of this host</h3>` + checkRows(list.sort((a, b) => a.key.localeCompare(b.key)), [['check', c => esc(c.name)], ['from', c => esc(c.probe)], ['state', vState], ['', vVal]]);
  const svcs = (T.services || []).filter(s => s.backend?.host === id);
  if (svcs.length) h += `<h3>Services it serves</h3><ul class="ev">${svcs.map(s => `<li><a class="lnk" href="#service=${esc(s.domain)}">${esc(s.domain)}</a> <span class="muted">:${s.backend.port}</span></li>`).join('')}</ul>`;
  return h;
}
function verdictFor(svc) {
  const e2e = checksOf(c => c.kind === 'service' && c.subject === svc.domain), be = checksOf(c => c.kind === 'backend' && svc.backend && c.id === 'be:' + svc.backend.addr + ':' + svc.backend.port);
  const down = e2e.filter(c => c.verdict?.state === 'down'), beDown = be.some(c => c.verdict?.state === 'down'), beOK = be.some(c => c.verdict?.state === 'ok' || c.verdict?.state === 'degraded');
  let text = 'fine';
  if (svc.mode !== 'http') text = 'L4 service (checked at its proxy instances)';
  else if (!e2e.length) text = 'not checked end to end';
  else if (down.length && beDown) text = 'the service is down (its backend does not answer)';
  else if (down.length === e2e.length && beOK) text = 'reachable inside, broken through the proxy (see problems)';
  else if (down.length === e2e.length) text = 'down from everywhere';
  else if (down.length) text = 'broken from ' + [...new Set(down.map(c => siteLabel(c.from)))].join(', ') + ' only – a path problem';
  return { e2e, be, text, bad: down.length > 0 || beDown };
}
function servicePanel(domain) {
  const svc = (T.services || []).find(s => s.domain === domain);
  if (!svc) return `<div class="empty-note">Unknown service.</div>`;
  const v = verdictFor(svc);
  let h = `<div class="muted"><a class="lnk" href="#view=services">← services</a></div><h2>${esc(domain)}</h2>`;
  h += `<dl class="kv"><dt>verdict</dt><dd>${esc(v.text)}</dd><dt>proxy cluster</dt><dd>${esc(svc.cluster)}</dd><dt>mode</dt><dd>${esc(svc.mode)}${svc.reaches ? '' : ' · login in front (checks stop at the proxy)'}</dd>` +
    (svc.backend ? `<dt>backend</dt><dd><a class="lnk" href="#host=${esc(svc.backend.host)}">${esc(hostLabel(svc.backend.host))}</a> <span class="mono">${esc(svc.backend.addr)}:${svc.backend.port}</span></dd>` : '') + `</dl>`;
  h += `<h3>End to end (from every probe)</h3>` + checkRows(v.e2e, [['from', c => esc(c.probe) + ' <span class="muted">' + esc(siteLabel(c.from)) + '</span>'], ['state', vState], ['', vVal]]);
  h += `<h3>Backend (from inside its site)</h3>` + checkRows(v.be, [['from', c => esc(c.probe)], ['state', vState], ['', vVal]]);
  const l4 = checksOf(c => c.kind === 'l4' && c.subject === domain);
  if (l4.length) h += `<h3>Proxy ports</h3>` + checkRows(l4, [['check', c => esc(c.name)], ['from', c => esc(c.probe)], ['state', vState], ['', vVal]]);
  return h;
}
async function drawRight(r) {
  let h;
  switch (r.k) {
    case 'problem': h = await problemPanel(r.v); break;
    case 'check': h = await checkPanel(r.v); break;
    case 'site': h = sitePanel(r.v); break;
    case 'cell': h = CHECKS ? cellPanel(r.v) : '<div class="muted">loading…</div>'; break;
    case 'host': h = CHECKS ? hostPanel(r.v) : '<div class="muted">loading…</div>'; break;
    case 'service': h = CHECKS ? servicePanel(r.v) : '<div class="muted">loading…</div>'; break;
    default: h = overviewPanel();
  }
  const right = $('#right'), keep = right.dataset.key === location.hash ? right.scrollTop : 0;
  right.innerHTML = h; right.dataset.key = location.hash; right.scrollTop = keep;
  if (r.k === 'check') drawGraph();
}
$('#right').addEventListener('click', async e => {
  if (e.target.closest('[data-back]')) { history.back(); return; }
  const rb = e.target.closest('[data-range]');
  if (rb) { range = rb.dataset.range; document.querySelectorAll('#right .ranges button').forEach(b => b.classList.toggle('on', b.dataset.range === range)); drawGraph(); return; }
  const m = e.target.closest('[data-mute]');
  if (m) {
    m.disabled = true;
    await fetch('api/v1/rules/' + encodeURIComponent(m.dataset.mute), { method: 'PUT', headers: { 'X-Netmap': '1', 'Content-Type': 'application/json' }, body: JSON.stringify({ mute_until: new Date(Date.now() + 864e5).toISOString() }) });
    m.textContent = 'muted for 24 h'; return;
  }
  const row = e.target.closest('[data-href]'); if (row) location.hash = row.dataset.href;
});

// ---------- list views ----------
function drawList(view) {
  const box = $('#listCard');
  if (view === 'problems') {
    get('api/v1/problems?days=30').then(all => {
      box.innerHTML = `<div class="sv-head"><h2>Problems, last 30 days</h2><span class="muted">${all.length}</span></div>` + (all.length ? `<div class="plist">${all.map(problemCard).join('')}</div>` : '<div class="empty-note">None.</div>');
    });
    return;
  }
  if (!CHECKS) { box.innerHTML = '<div class="muted">loading…</div>'; return; }
  if (view === 'services') {
    const svcs = (T.services || []).filter(s => s.monitor);
    const sitesWithProbes = S.sites.filter(s => s.probes?.length);
    let h = `<div class="sv-head"><h2>Services</h2><span class="muted">end to end from every site with a probe, and the backend from inside</span></div><table class="lst"><tr><th>service</th>${sitesWithProbes.map(s => `<th>${esc(s.label)}</th>`).join('')}<th>backend</th><th>verdict</th></tr>`;
    svcs.sort((a, b) => verdictFor(b).bad - verdictFor(a).bad || a.domain.localeCompare(b.domain)).forEach(s => {
      const v = verdictFor(s);
      h += `<tr class="row" data-href="#service=${esc(s.domain)}"><td>${esc(s.domain)}</td>` + sitesWithProbes.map(site => {
        const cs = v.e2e.filter(c => c.from === site.id);
        return `<td class="dots">${cs.map(c => `<span class="dot bg-${stCls(c.verdict?.state)}" title="${esc(c.probe + ': ' + (c.verdict?.state || ''))}"></span>`).join('') || '<span class="muted">–</span>'}</td>`;
      }).join('') + `<td class="dots">${v.be.map(c => `<span class="dot bg-${stCls(c.verdict?.state)}" title="${esc(c.probe)}"></span>`).join('') || '<span class="muted">–</span>'}</td><td>${esc(v.text)}</td></tr>`;
    });
    box.innerHTML = h + '</table>';
    return;
  }
  // checks
  // state filter: "not ok" by default (everything that needs a look), kept while the list refreshes
  const q = box.querySelector('#cq')?.value || '', sel = box.querySelector('#cs')?.value ?? 'notok';
  const match = st => sel === '' || st === sel || sel === 'notok' && st !== 'ok' || sel === 'bad' && ['down', 'degraded'].includes(st);
  const rows = CHECKS.filter(c => match(c.verdict?.state || 'unknown') && (!q || (c.key + ' ' + c.name).toLowerCase().includes(q.toLowerCase())));
  box.innerHTML = `<div class="sv-head"><h2>Checks</h2><span class="muted">${rows.length} of ${CHECKS.length}</span></div><div class="filters"><input id="cq" placeholder="filter" value="${esc(q)}"><select id="cs">${[['notok', 'not ok'], ['', 'all states'], ['bad', 'down or degraded'], ['down', 'down'], ['degraded', 'degraded'], ['unknown', 'unknown'], ['unproven', 'unproven'], ['ok', 'ok']].map(([o, l]) => `<option value="${o}"${o === sel ? ' selected' : ''}>${l}</option>`).join('')}</select></div>` +
    (!rows.length && sel === 'notok' && !q ? '<div class="ok-banner">Every check is ok.</div>' : '') +
    (rows.length || sel !== 'notok' || q ? checkRows(rows.slice(0, 600), [['check', c => esc(c.name)], ['kind', c => esc(KIND_LABEL[c.kind] || c.kind)], ['from', c => esc(c.probe)], ['state', vState], ['', vVal]]) : '');
  const f = box.querySelector('#cq'); if (q) { f.focus(); f.setSelectionRange(q.length, q.length); }
}
$('#listCard').addEventListener('input', e => { if (e.target.id === 'cq' || e.target.id === 'cs') drawList('checks'); });
$('#listCard').addEventListener('click', e => { const row = e.target.closest('[data-href]'); if (row) location.hash = row.dataset.href; });

load(true);
setInterval(() => { if (!document.hidden) load(); }, 30000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) load(); });
})();

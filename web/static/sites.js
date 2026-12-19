// netmap Sites view: sites around the internet, the paths between them, problems and their evidence.
// No build step; data from /api/v1/*.
(() => {
'use strict';
const C = window.NetmapCharts, esc = C.esc, fmtMs = C.fmtMs;
const $ = s => document.querySelector(s);
let S = null, T = null, CHECKS = null, checksAt = 0, range = '1d', ROUTES = null, routesAt = 0, GEO = null, SUM = null, sumAt = 0, sumBusy = false;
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
    if (listPage() && !sumBusy && (!SUM || Date.now() - sumAt > 60000)) {
      sumBusy = true;
      get('api/v1/summary').then(x => { SUM = x; sumAt = Date.now(); if (listPage()) render(); }).catch(() => {}).finally(() => { sumBusy = false; });
    }
    if (MODE !== 'sites' && (force || !ROUTES || (MODE === 'geo' && !GEO) || Date.now() - routesAt > 60000)) {
      [ROUTES, GEO] = await Promise.all([get('api/v1/routes'), MODE === 'geo' ? get('api/v1/geo') : Promise.resolve(GEO)]); routesAt = Date.now();
    }
    renderStatus(); render();
  } catch (e) { $('#status').textContent = String(e.message || e); $('#status').classList.add('bad'); }
}
const needChecks = () => /^#(view=(services|checks)|checks|services|host=|service=|cell=|site=)/.test(location.hash) && !CHECKS;
const listPage = () => { const k = route().k; return k === 'checks' || k === 'services' ? k : ''; };
function renderStatus() {
  const silent = S.probes.filter(p => p.silent), open = S.problems.filter(p => p.state === 'open');
  const st = $('#status');
  st.classList.toggle('bad', silent.length > 0 || (S.health || []).length > 0);
  st.textContent = `${S.version} · ${S.probes.length - silent.length}/${S.probes.length} probes · ${open.length ? open.length + ' open problem' + (open.length > 1 ? 's' : '') : 'no open problems'}`;
  st.title = (S.health || []).join('; ');
}

// ---------- routing ----------
function route() {
  // the list pages: #checks[/<target>[/<check key>]], #services[/<domain>[/<check key>]] (parts URI-encoded)
  const m = location.hash.slice(1).match(/^(checks|services)(?:\/([^/]*)(?:\/(.*))?)?$/);
  if (m) return { k: m[1], v: m[2] ? decodeURIComponent(m[2]) : '', sel: m[3] ? decodeURIComponent(m[3]) : '' };
  const h = decodeURIComponent(location.hash.slice(1)), [k, ...rest] = h.split('='), v = rest.join('=');
  if (k === 'view' && (v === 'checks' || v === 'services')) return { k: v, v: '', sel: '' }; // old links
  if (k === 'service') return { k: 'services', v, sel: '' };
  return { k: k || '', v };
}
const pageHash = (page, id, key) => '#' + page + (id ? '/' + encodeURIComponent(id) + (key ? '/' + encodeURIComponent(key) : '') : '');
function render() {
  if (!S || !T) return;
  const r = route(), page = listPage(), view = page || (r.k === 'view' ? r.v : 'overview');
  document.querySelectorAll('#subnav a').forEach(a => a.classList.toggle('on', a.dataset.view === view));
  document.body.classList.toggle('wide', !!page);
  if (page) { $('#mapCard').hidden = true; $('#matrixCard').hidden = true; $('#listCard').hidden = false; drawTargets(page, r); drawTargetPage(page, r); return; }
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
  if (!st) for (const c of Object.keys(S.pending || {})) { // only pending problems: muted, not yet a problem
    const [kind, rest] = c.split(/:(.*)/);
    if (((kind === 'uplink' || kind === 'lan' || kind === 'gw') && rest === sid) || (kind === 'box' && host(rest)?.site === sid)) st = 'pending';
  }
  return st || 'ok';
}
// combining states: down beats degraded beats ok; "no data" only when nothing was measured
const RANK = { '': 0, unknown: 0, unproven: 0, ok: 1, pending: 1.5, degraded: 2, down: 3 };
const worst = (a, b) => !a || (RANK[b] || 0) > (RANK[a] || 0) ? b : a;
function uplinkState(sid) {
  const c = S.components['uplink:' + sid];
  if (c) return kindState(c);
  if (S.pending?.['uplink:' + sid]) return 'pending'; // the measurements look off, but it's not a problem (yet)
  const inet = S.internet[sid];
  return inet ? (['down', 'degraded', 'pending', 'ok'].includes(inet.state) ? inet.state : 'unknown') : 'unknown';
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
  const detail = MODE !== 'sites' && ROUTES && (MODE !== 'geo' || GEO);
  $('#geoInfo').hidden = MODE !== 'geo';
  const W = 860, H = detail ? 640 : Math.max(380, 140 + sites.length * 40), cx = W / 2, cy = H / 2, rx = W / 2 - 100, ry = H / 2 - 50;
  document.querySelectorAll('#mapMode button').forEach(b => b.classList.toggle('on', b.dataset.mode === MODE));
  if (detail) { if (MODE === 'geo') drawGeo(svg); else drawPaths(svg); return; }
  svg.style.width = ''; svg.style.aspectRatio = ''; svg.classList.remove('paths', 'geo', 'pzoomed', 'pdrag');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  const pos = {};
  sites.forEach((s, i) => { const a = -Math.PI / 2 + i * 2 * Math.PI / sites.length; pos[s.id] = { x: cx + rx * Math.cos(a), y: cy + ry * Math.sin(a) }; });
  let g = '';
  const selSite = route().k === 'site' ? route().v : '';
  const probed = sites.filter(s => s.probes?.length);
  {
  // links between sites with probes on both ends, curved away from the centre so they clear the internet circle (r 44);
  // two sites opposite each other have their middle at the centre: their link bends sideways instead of running
  // straight under the two uplinks
  for (let i = 0; i < probed.length; i++) for (let j = i + 1; j < probed.length; j++) {
    const a = pos[probed[i].id], b = pos[probed[j].id], p = pairState(probed[i].id, probed[j].id);
    const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2, d = Math.hypot(mx - cx, my - cy);
    let ux, uy;
    if (d >= 20) { ux = (mx - cx) / d; uy = (my - cy) / d; }
    else { const l = Math.hypot(b.x - a.x, b.y - a.y) || 1; ux = -(b.y - a.y) / l; uy = (b.x - a.x) / l; if (ux + uy < 0) { ux = -ux; uy = -uy; } }
    const bow = Math.max(55, 2 * (76 - d)); // the curve's middle lies bow/2 beyond the chord's middle
    const qx = mx + ux * bow, qy = my + uy * bow, path = `M${a.x} ${a.y} Q${qx} ${qy} ${b.x} ${b.y}`;
    const href = '#cell=' + probed[i].id + '~' + probed[j].id;
    g += `<g data-href="${esc(href)}"><path class="link thin c-${p.st || 'unknown'}" d="${path}"/><path class="linkhit" d="${path}"><title>${esc(probed[i].label)} ↔ ${esc(probed[j].label)}</title></path>`;
    // the label on the curve: its middle, or for a link across the centre a third of the way (the middle sits on an uplink)
    const t = d < 20 ? 0.3 : 0.5, bz = (u, v, w) => (1 - t) ** 2 * u + 2 * t * (1 - t) * v + t * t * w;
    if (p.med != null) g += `<text class="lbl" x="${bz(a.x, qx, b.x)}" y="${bz(a.y, qy, b.y) - 4}" text-anchor="middle">${esc(fmtMs(p.med))}</text>`;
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
  const hops = (r.hops || []).filter(h => h.ip && !inRanges(h.ip, own));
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

// The route map (Routes / Hops): one graph laid out like a transit map – see metro.js. Every site, network (Routes)
// or router (Hops) and internet target once, sites at their coordinates (overlay location), lanes per start site,
// bridges where links cross without meeting, arrows in the direction the routes run; hover highlights the routes
// through anything, a click keeps them highlighted (a site: also its details) until a click elsewhere or on it again.
const SRC_COLORS = ['#5B9BD5', '#5DCAA5', '#EF9F27', '#D4537E', '#9B8CF0', '#97C459', '#F0997B'];
// the Geo route map: the same routes on a real map, routers placed by city – see geo.js
function drawGeo(svg) {
  const order = S.sites.map(s => s.id);
  const srcSites = [...new Set(ROUTES.map(r => r.from))].sort((a, b) => order.indexOf(a) - order.indexOf(b));
  const color = Object.fromEntries(srcSites.map((s, i) => [s, SRC_COLORS[i % SRC_COLORS.length]]));
  $('#mapNote').textContent = '';
  window.NetmapGeo.draw(svg, { routes: ROUTES, geo: GEO, sites: (T.sites || []).map(s => ({ id: s.id, location: s.location, ranges: s.ranges })),
    order, color, siteLabel, fmtMs, info: $('#geoInfo'), after: svg => applyPin(svg) });
}
const routeMap = svg => svg.classList.contains('paths') || svg.classList.contains('geo');
function drawPaths(svg) {
  window.NetmapGeo.leave(svg);
  const order = S.sites.map(s => s.id);
  const srcSites = [...new Set(ROUTES.map(r => r.from))].sort((a, b) => order.indexOf(a) - order.indexOf(b));
  const color = Object.fromEntries(srcSites.map((s, i) => [s, SRC_COLORS[i % SRC_COLORS.length]]));
  const o = { routes: ROUTES, seqs: ROUTES.map(r => routeSeq(r)), sites: (T.sites || []).map(s => ({ id: s.id, location: s.location })),
    order, color, mode: MODE, siteLabel, fmtMs,
    note: t => { $('#mapNote').textContent = t; },
    after: svg => { $('#mapNote').textContent = ''; applyPin(svg); }, // no note once drawn (also after a background layout)
    current: () => MODE === o.mode && !$('#mapCard').hidden }; // still the view that asked when a layout finishes
  window.NetmapMetro.draw(svg, o);
}
// hover: highlight the routes through what the pointer is on; a click pins that (a stop by PIN, a site by #site=)
// and hover rests until the pin is let go
let PIN = '';
const pinned = () => PIN || (route().k === 'site' ? 'S:' + route().v : '');
function highlight(svg, t) {
  const set = t ? new Set(t.dataset.r.split(' ')) : null;
  svg.querySelectorAll('[data-r]').forEach(el => el.classList.toggle('hov', !!set && el.dataset.r.split(' ').some(r => set.has(r))));
  svg.classList.toggle('phov', !!set);
}
function applyPin(svg = $('#sitemap')) {
  svg.querySelectorAll('.pin').forEach(el => el.classList.remove('pin'));
  const id = pinned(), t = id ? [...svg.querySelectorAll('.pn[data-n]')].find(el => el.dataset.n === id) || null : null;
  if (id && !t && PIN === id) PIN = ''; // that stop is gone (new routes)
  t?.classList.add('pin');
  highlight(svg, t);
}
$('#sitemap').addEventListener('mouseover', e => {
  const svg = $('#sitemap'); if (!routeMap(svg) || svg.querySelector('.pin')) return;
  const t = e.target.closest('[data-r]'); if (t) highlight(svg, t);
});
$('#sitemap').addEventListener('mouseleave', () => { const svg = $('#sitemap'); if (routeMap(svg) && !svg.querySelector('.pin')) highlight(svg, null); });
$('#mapMode').addEventListener('click', e => {
  const b = e.target.closest('[data-mode]'); if (!b) return;
  MODE = b.dataset.mode;
  try { localStorage.setItem('netmap.mapmode', MODE); } catch (err) { }
  if (MODE !== 'sites' && (!ROUTES || (MODE === 'geo' && !GEO))) load(); else drawMap();
});
$('#sitemap').addEventListener('click', e => {
  const svg = $('#sitemap');
  if (routeMap(svg)) {
    const t = e.target.closest('.pn[data-n]'), id = t?.dataset.n || '', site = route().k === 'site';
    if (t?.dataset.href) { PIN = ''; location.hash = site && 'S:' + route().v === id ? '' : t.dataset.href; return; } // a site
    PIN = id && PIN !== id ? id : ''; // a stop or internet target: pin, or let go; anywhere else: let go
    if (site) location.hash = ''; else applyPin(svg);
    return;
  }
  const g = e.target.closest('[data-href]'); if (!g) return;
  // clicking the selected site again unselects it (back to the overview)
  location.hash = decodeURIComponent(location.hash) === g.dataset.href && g.dataset.href.startsWith('#site=') ? '' : g.dataset.href;
});

// ---------- matrix ----------
// a layer's state as text; colours follow problems, the measured state is added when it differs
const layerText = l => !l ? '–' : l.state + (l.live && l.live !== l.state ? ` (measured: ${l.live}, no problem${l.state === 'pending' ? ' yet' : ''})` : '');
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
      h += `<td class="cell st-${c.state}" data-href="#cell=${esc(f.id + '~' + t.id)}" title="${esc(LAYERS.map(([k, n]) => n + ': ' + layerText(c.layers[k])).join('\n'))}"><div class="bars">${LAYERS.map(([k]) => `<i class="bg-${c.layers[k]?.state || ''}" style="${c.layers[k] ? '' : 'opacity:.25'}"></i>`).join('')}</div>` +
        `<span class="cellv">${meds.length ? esc(fmtMs(meds[Math.floor(meds.length / 2)])) : ''}${loss > 0.5 ? ' · ' + loss.toFixed(1) + '%' : ''}</span></td>`;
    }
    const inet = S.internet[f.id];
    h += inet ? `<td class="cell st-${inet.state}" data-href="#site=${esc(f.id)}" title="${esc('internet: ' + layerText(inet))}"><div class="bars"><i class="bg-${inet.state}"></i></div><span class="cellv">${inet.med ? esc(fmtMs(inet.med)) : ''}${inet.loss > 0.5 ? ' · ' + inet.loss.toFixed(1) + '%' : ''}</span></td>` : '<td class="cell st-unknown"></td>';
    h += `</tr>`;
  }
  $('#matrix').innerHTML = sites.length ? h + '</table>' : '<div class="empty-note">No probe has reported yet.</div>';
}
$('#matrix').addEventListener('click', e => { const td = e.target.closest('[data-href]'); if (td) location.hash = td.dataset.href; });

// ---------- right panel ----------
// open before pending before closed; down before the rest; newest first
const PSTATE = { open: 0, pending: 1, closed: 2 };
const byProblem = (a, b) => (PSTATE[a.state] ?? 1) - (PSTATE[b.state] ?? 1) || (a.state !== 'closed' && (a.kind === 'down') !== (b.kind === 'down') ? (a.kind === 'down' ? -1 : 1) : 0) ||
  Date.parse(b.closed || b.first_seen) - Date.parse(a.closed || a.first_seen);
function problemCard(p) {
  const open = p.state !== 'closed';
  return `<div class="prob k-${esc(p.kind)}${open ? '' : ' closed'}" data-href="#problem=${p.id}"><div class="pt">${KIND_ICON[p.kind] || ''} ${esc(p.title)}` +
    `<span class="tag ${esc(p.state)}">${esc(p.state === 'closed' && p.outcome ? p.outcome : p.state)}</span>${p.silent ? `<span class="tag silent"${p.quiet ? ` title="${esc(p.quiet)}"` : ''}>not notified</span>` : ''}${p.routes?.length ? '<span class="tag">route changed</span>' : ''}</div>` +
    `<div class="ps">${open ? 'since ' + time(p.first_seen) : time(p.first_seen) + ' – ' + time(p.closed).split(', ').pop()} · ${p.explains.length} paths${p.from?.length ? ' · seen from ' + esc(p.from.join(', ')) : ''}</div></div>`;
}
function overviewPanel() {
  const cur = S.problems.filter(p => p.state !== 'closed').sort(byProblem), past = S.problems.filter(p => p.state === 'closed').sort(byProblem);
  let h = (S.health || []).length ? `<div class="banner">Monitoring itself: ${esc(S.health.join('; '))}</div>` : '';
  h += `<h2>Problems</h2>`;
  h += cur.length ? `<div class="plist">${cur.map(problemCard).join('')}</div>` : `<div class="ok-banner">Everything measured looks normal.</div>`;
  if (S.retired?.length) h += `<h3>Retired <span class="muted">· off until they answer again</span></h3><div class="plist">${S.retired.map(r => `<div class="prob retired"><div class="pt">⚪ ${esc(r.label)}<button class="small" data-unretire="${esc(r.component)}" title="check it as usual again now">end</button></div><div class="ps">since ${time(r.since)}</div></div>`).join('')}</div>`;
  if (past.length) h += `<h3>Resolved in the last 24 h</h3><div class="plist">${past.slice(0, 10).map(problemCard).join('')}</div>`;
  h += `<h3>Probes</h3><table class="lst"><tr><th>probe</th><th>site</th><th>last report</th><th>checks</th></tr>` +
    S.probes.map(p => `<tr><td><span class="dot bg-${p.silent ? 'down' : 'ok'}"></span>${esc(p.name)}${p.core ? ' <span class="muted">(core)</span>' : ''}</td><td>${esc(siteLabel(p.site) || '–')}</td><td>${p.core ? 'built in' : esc(ago(p.last_seen))}</td><td>${p.tasks || 0}</td></tr>`).join('') + `</table>`;
  return h;
}
// A problem as pictures: one chart of every failing path – how far above its normal level (latency), how much it
// lost (loss) or when it answered (down) – with the time it was pending and open shaded; then one row per path:
// a link to it, where it is measured from, its own small chart and how it is now.
const PCOL = ['#5B9BD5', '#EF9F27', '#D4537E', '#5DCAA5', '#9B8CF0', '#97C459', '#F0997B', '#4FC3D9', '#E2C044', '#C77DD6'];
function probVal(kind, pt, base) { // the value a point shows: ms above normal, loss %, or null (no answer / no data)
  if (!pt || !pt.n) return null;
  if (kind === 'loss') return pt.loss * 100;
  if (kind === 'down') return pt.ok > 0 ? 1 : 0;
  return pt.ok > 0 && base > 0 ? pt.med - base : null;
}
function probChart(v, W, H, only) { // only: one path (its small chart), else all
  const p = v.problem, kind = p.kind, t0 = Date.parse(v.from), t1 = Date.parse(v.to), L = only ? 2 : 44, B = only ? 2 : 18, T = only ? 2 : 8;
  const paths = only ? [only] : v.paths, x = t => L + (t - t0) / (t1 - t0) * (W - L - 4);
  const pend = Date.parse(p.first_seen), opened = p.opened ? Date.parse(p.opened) : null, end = p.closed ? Date.parse(p.closed) : t1;
  let s = `<svg viewBox="0 0 ${W} ${H}" ${only ? `width="${W}" height="${H}"` : ''} class="pchart">`;
  // when it was a problem: pending (light), open (stronger)
  s += `<rect class="pband pend" x="${x(pend).toFixed(1)}" y="${T}" width="${Math.max(1, x(opened || end) - x(pend)).toFixed(1)}" height="${H - B - T}"><title>pending</title></rect>`;
  if (opened) s += `<rect class="pband open" x="${x(opened).toFixed(1)}" y="${T}" width="${Math.max(1, x(end) - x(opened)).toFixed(1)}" height="${H - B - T}"><title>open${p.closed ? '' : ' (still)'}</title></rect>`;
  if (kind === 'down') { // one strip per path: answered (green), no answer (red)
    const rh = Math.min(18, (H - B - T) / paths.length);
    paths.forEach((pp, i) => { const y = T + i * rh, step = (pp.step || 60) * 1000;
      for (const pt of pp.points || []) { const val = probVal(kind, pt, pp.base); if (val === null) continue;
        const t = Date.parse(pt.t); s += `<rect x="${x(t).toFixed(1)}" y="${(y + 1).toFixed(1)}" width="${Math.max(1, x(t + step) - x(t)).toFixed(1)}" height="${(rh - 2).toFixed(1)}" class="${val ? 'gok' : 'gdown'}"/>`; }
      if (!only) s += `<text class="plbl" x="${L - 4}" y="${(y + rh / 2 + 3).toFixed(1)}" text-anchor="end">${i + 1}</text>`; });
  } else {
    const vals = paths.flatMap(pp => (pp.points || []).map(pt => probVal(kind, pt, pp.base)).filter(v => v !== null)).sort((a, b) => a - b);
    // the scale fits most paths: the median of the paths' own highs (a path far above the rest is clipped, marked ▲)
    const highs = paths.map(pp => { const vs = (pp.points || []).map(pt => probVal(kind, pt, pp.base)).filter(v => v !== null).sort((a, b) => a - b);
      return vs.length ? vs[Math.min(vs.length - 1, Math.floor(vs.length * 0.97))] : 0; }).sort((a, b) => a - b);
    const lo = Math.min(0, vals.length ? vals[Math.floor(vals.length * 0.02)] : 0), hi = Math.max(kind === 'loss' ? 5 : 2, (highs[Math.floor((highs.length - 1) / 2)] || 1) * 1.3);
    const y = val => T + (hi - Math.max(lo, Math.min(hi, val))) / (hi - lo) * (H - B - T);
    if (!only) { // axis: zero = normal, a few steps
      for (const g of [lo, 0, hi / 2, hi]) if (g >= lo) s += `<line class="pgrid${g === 0 ? ' zero' : ''}" x1="${L}" x2="${W - 4}" y1="${y(g).toFixed(1)}" y2="${y(g).toFixed(1)}"/><text class="plbl" x="${L - 4}" y="${(y(g) + 3).toFixed(1)}" text-anchor="end">${kind === 'loss' ? g.toFixed(0) + '%' : (g > 0 ? '+' : g < 0 ? '−' : '') + fmtMs(Math.abs(g))}</text>`;
    } else s += `<line class="pgrid zero" x1="0" x2="${W}" y1="${y(0).toFixed(1)}" y2="${y(0).toFixed(1)}"/>`;
    paths.forEach((pp, i) => { let d = '', prev = null;
      // a gap = much longer than this path's usual spacing (an HTTP check runs every 2 min in 1-min slots)
      const ts = (pp.points || []).filter(pt => probVal(kind, pt, pp.base) !== null).map(pt => Date.parse(pt.t)), gaps = ts.slice(1).map((t, j) => t - ts[j]).sort((a, b) => a - b);
      const step = Math.max((pp.step || 60) * 1000, gaps.length ? gaps[Math.floor(gaps.length / 2)] : 0) * 1.7;
      const col = only ? PCOL[v.paths.indexOf(only) % PCOL.length] : PCOL[i % PCOL.length];
      let clip = '', lastClip = -1e9;
      for (const pt of pp.points || []) { const t = Date.parse(pt.t), val = probVal(kind, pt, pp.base);
        if (val === null) { prev = null; continue; }
        d += (prev !== null && t - prev <= step ? 'L' : 'M') + x(t).toFixed(1) + ',' + y(val).toFixed(1); prev = t;
        if (!only && val > hi && x(t) - lastClip > 8) { lastClip = x(t); clip += `<path d="M${(x(t) - 3).toFixed(1)},${(T + 5).toFixed(1)}L${x(t).toFixed(1)},${T.toFixed(1)}L${(x(t) + 3).toFixed(1)},${(T + 5).toFixed(1)}Z" fill="${col}"><title>${esc(pp.name)}: ${kind === 'loss' ? val.toFixed(0) + ' %' : '+' + fmtMs(val)} (above the scale)</title></path>`; } }
      s += clip;
      s += `<path d="${d}" fill="none" stroke="${col}" stroke-width="${only ? 1.4 : 1.6}" stroke-linejoin="round"><title>${esc(pp.name)} · from ${esc(pp.probe)}</title></path>`; });
  }
  if (!only) { // time labels: start, problem began, end
    const tl = t => new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    for (const t of [t0, pend, t1]) s += `<text class="plbl" x="${Math.min(W - 30, Math.max(L, x(t))).toFixed(1)}" y="${H - 4}" text-anchor="middle">${tl(t)}</text>`;
  }
  return s + '</svg>';
}
const compHref = c => { const [k, r] = c.split(/:(.*)/); if (['uplink', 'lan', 'gw', 'isp'].includes(k)) return '#site=' + encodeURIComponent(r); if (k === 'box' || k === 'backend') return '#host=' + encodeURIComponent(r); if (k === 'probe') { const pr = S.probes.find(x => x.name === r); return pr?.site ? '#site=' + encodeURIComponent(pr.site) : ''; } return ''; };
async function problemPanel(id) {
  let v;
  try { v = await get('api/v1/problem-view?id=' + encodeURIComponent(id)); } catch (e) { v = null; }
  let p = v?.problem || S.problems.find(x => String(x.id) === id);
  if (!p) { const all = await get('api/v1/problems?days=30'); p = all.find(x => String(x.id) === id); }
  if (!p) return `<h2>Problem #${esc(id)}</h2><div class="empty-note">Not found (older than 30 days?).</div>`;
  p.components ||= []; p.explains ||= [];
  let h = `<div class="muted"><a class="lnk" href="#">← overview</a></div><h2>${KIND_ICON[p.kind] || ''} ${esc(p.title)}</h2>`;
  h += `<div class="pmeta"><span class="tag ${esc(p.state)}">${esc(p.state === 'closed' && p.outcome ? p.outcome : p.state)}</span>${p.silent ? `<span class="tag silent">not notified${p.quiet ? ': ' + esc(p.quiet) : ''}</span>` : ''}` +
    `<span class="muted">since ${time(p.first_seen)}${p.opened ? ' · open ' + time(p.opened).split(', ').pop() : ''}${p.closed ? ' · until ' + time(p.closed).split(', ').pop() : ' · last seen ' + ago(p.last_seen)}${p.from?.length ? ' · seen from ' + esc(p.from.join(', ')) : ''}</span></div>`;
  // cause: what it could be, each a link where there is a page for it
  h += `<div class="pcause"><span class="muted">${p.components.length > 1 ? 'one of' : 'cause'}</span>${p.components.map(c => { const href = compHref(c), lb = esc(p.labels?.[c] || c);
    return href ? `<a class="chip" href="${href}" title="${esc(c)}">${lb}</a>` : `<span class="chip" title="${esc(c)}">${lb}</span>`; }).join(p.components.length > 1 ? '<span class="muted">or</span>' : '')}</div>`;
  if (v?.paths?.length) {
    const unit = p.kind === 'loss' ? 'loss %' : p.kind === 'down' ? 'answered (green) / no answer (red)' : 'ms above each path\'s normal level';
    h += `<h3>What it looks like <span class="muted">· ${unit} · shaded: pending, then open</span></h3><div class="chart">${probChart(v, 440, p.kind === 'down' ? Math.max(90, 26 + v.paths.length * 18) : 190)}</div>`;
    h += `<h3>Failing paths (${p.explains.length})</h3><div class="ppaths">` + v.paths.map((pp, i) => {
      const now = pp.state === 'down' ? 'no answer' : pp.med && pp.base ? `${pp.med - pp.base >= 0 ? '+' : ''}${fmtMs(pp.med - pp.base)} <span class="muted">(normal ${fmtMs(pp.base)})</span>` : esc(pp.state || '–');
      return `<a class="prow" href="#check=${encodeURIComponent(pp.key)}" title="${esc(pp.name + ' · from ' + (pp.probe || '–'))}"><span class="sw" style="background:${PCOL[i % PCOL.length]}"></span>` +
        `<span class="pn2">${p.kind === 'down' ? `<span class="muted">${i + 1}</span> ` : ''}${esc(pp.name)}<span class="muted"> · from ${esc(pp.probe || '–')}</span></span>` +
        `<span class="pline">${probChart(v, 140, 24, pp)}<span class="pnow"><span class="dot bg-${stCls(pp.state)}"></span>${now}</span></span></a>`; }).join('') +
      (p.explains.length > v.paths.length ? `<div class="muted">… and ${p.explains.length - v.paths.length} more</div>` : '') + `</div>`;
  } else {
    h += `<h3>Failing paths (${p.explains.length})</h3><ul class="ev">${p.explains.slice(0, 60).map(k => `<li><a class="lnk" href="#check=${encodeURIComponent(k)}">${esc(k.replace('|', ' · from '))}</a></li>`).join('')}</ul>`;
  }
  if (p.routes?.length) h += `<h3>Route changes around its start</h3><ul class="ev">${p.routes.map(e => `<li>${esc(e)}</li>`).join('')}</ul>`;
  const ev = (p.evidence || []).filter(e => !(p.routes || []).includes(e));
  if (ev.length) h += `<details class="pev"><summary>Evidence as text (${ev.length})</summary><ul class="ev">${ev.map(e => `<li>${esc(e)}</li>`).join('')}</ul></details>`;
  if (v?.can_retire) { const c = p.components[0], lb = p.labels?.[c] || c;
    h += `<h3>Retire</h3><div class="muted">Taken out of service on purpose? It is then off – no problem, no message – until it answers again; then it is checked as usual by itself.</div>` +
      `<div class="filters"><button class="small" data-retire="${p.id}" data-label="${esc(lb)}">retire ${esc(lb.slice(0, 40))} until it answers again</button></div>`;
  } else if (v?.retire_why) h += `<div class="muted retire-no">Can't be retired: ${esc(v.retire_why)}.</div>`;
  h += `<h3>Silence</h3><div class="filters">${p.components.map(c => `<button class="small" data-mute="${esc(c)}">mute ${esc((p.labels?.[c] || c).slice(0, 40))} 24 h</button>`).join('')}</div>`;
  return h;
}
async function checkPanel(key) {
  let d;
  try { d = await get('api/v1/check?key=' + encodeURIComponent(key)); } catch (e) { return `<div class="empty-note">No such check.</div>`; }
  const v = d.verdict || {};
  PANEL_MARKS[key] = routeMarks(d.routes);
  let h = `<div class="muted"><a class="lnk" data-back="1">← back</a> · <a class="lnk" href="${pageHash('checks', d.id, key)}">full page →</a></div><h2>${esc(d.name)}</h2>`;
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
    h += `<h3>Route (since ${time(last.first)}${d.routes.length > 1 ? `, ${d.routes.length - 1} earlier` : ''})</h3><div class="hops">${(last.hops || []).map(x => `${String(x.ttl).padStart(2)}  ${x.ip ? esc(x.ip) + (x.rtt ? '  ' + x.rtt.toFixed(1) + ' ms' : '') + (x.name ? '  ' + esc(x.name) : '') : '*'}`).join('<br>')}</div>`;
    if (d.routes.length > 1) h += `<details><summary class="muted">earlier routes</summary>${d.routes.slice(0, -1).reverse().map(r => `<div class="muted" style="margin-top:6px">${time(r.first)} – ${time(r.last)}</div><div class="hops">${(r.hops || []).map(x => esc(x.ip || '*')).join(' → ')}</div>`).join('')}</details>`;
  }
  return h;
}
const PANEL_MARKS = {}; // check key -> route marks for the side panel's chart
async function drawGraph() {
  const div = $('#graph'); if (!div) return;
  const key = div.dataset.key, r = range;
  const d = await get(`api/v1/series?key=${encodeURIComponent(key)}&range=${r}`).catch(() => null);
  if (!div.isConnected || r !== range) return;
  const marks = PANEL_MARKS[key] || [];
  const lat = C.latencySVG(d, 380, 150, { range: r, marks }), loss = C.lossSVG(d, 380, 50, { range: r, marks });
  div.innerHTML = lat ? lat.replace('<svg ', '<svg class="gsvg" ') + (loss ? loss.replace('<svg ', '<svg class="gsvg" ') : '') : '<div class="muted">no data yet</div>';
}
const checksOf = f => (CHECKS || []).filter(f);
function checkRows(list, cols) {
  if (!list.length) return '<div class="empty-note">none</div>';
  return `<table class="lst"><tr>${cols.map(c => `<th>${c[0]}</th>`).join('')}</tr>` + list.map(c => `<tr class="row" data-href="#check=${encodeURIComponent(c.key)}">${cols.map(col => `<td>${col[1](c)}</td>`).join('')}</tr>`).join('') + '</table>';
}
const vState = c => `<span class="dot bg-${stCls(c.verdict?.state)}"></span>${esc(c.verdict?.state || 'unknown')}`;
const vVal = c => c.verdict?.med ? esc(fmtMs(c.verdict.med)) + (c.verdict.loss_pct > 0.5 ? ' · ' + c.verdict.loss_pct.toFixed(1) + '%' : '') : (c.verdict?.err ? `<span class="muted">${esc(c.verdict.err.slice(0, 50))}</span>` : '');
// a problem is about a site when one of its components is (uplink:x, lan:x, route:x~y, a box at the site …)
const atSite = (p, id) => p.components.some(c => c.endsWith(':' + id) || c.includes(id + '~') || c.includes('~' + id) || host(c.split(':')[1])?.site === id);
// site quality: every path from, to or through a site in one SmokePing-style chart (GET /api/v1/site-quality)
let QSCOPE = 'all', QRANGE = '1d';
const QHTML = {}, qkey = id => id + '|' + QSCOPE + '|' + QRANGE;
const QSCOPES = [['all', 'all paths', 'every path that starts here, ends here or passes this site'], ['out', 'from here', "this site's probes to elsewhere"], ['in', 'to here', "other sites' probes to or through this site"], ['inside', 'inside', "this site's probes to its own hosts and services"]];
async function drawQuality() {
  const div = $('#squal'); if (!div) return;
  const id = div.dataset.site, key = qkey(id), sc = QSCOPE, rg = QRANGE;
  const [d, past] = await Promise.all([get(`api/v1/site-quality?site=${encodeURIComponent(id)}&scope=${sc}&range=${rg}`).catch(() => null), C.RANGE_H[rg] > 24 ? get('api/v1/problems?days=30').catch(() => []) : Promise.resolve([])]);
  if (!div.isConnected || div.dataset.site !== id || key !== qkey(id)) return;
  const W = Math.max(300, div.clientWidth);
  const seen = new Set(), probs = [];
  S.problems.concat(past || []).forEach(p => { p.components ||= []; if (!seen.has(p.id) && atSite(p, id)) { seen.add(p.id); probs.push(p); } });
  const marks = probs.map(p => ({ t0: Date.parse(p.opened || p.first_seen), t1: p.closed ? Date.parse(p.closed) : Date.now(), open: p.state !== 'closed', kind: p.kind === 'down' ? 'down' : p.kind === 'loss' ? 'loss' : 'latency' }));
  let h = `<div class="from">${QSCOPES.map(([v, l, t]) => `<a class="fchip${v === sc ? ' on' : ''}" data-qscope="${v}" title="${esc(t)}">${l}${d?.scopes?.[v] != null ? ` <span class="muted">${d.scopes[v]}</span>` : ''}</a>`).join('')}</div>` +
    `<div class="ranges">${['3h', '1d', '7d', '30d', '180d', '1y', '5y'].map(x => `<button data-qrange="${x}" class="${x === rg ? 'on' : ''}">${x}</button>`).join('')}</div>`;
  if (!d || !d.points?.length) { div.innerHTML = QHTML[key] = h + '<div class="muted">No data for this site and range.</div>'; return; }
  const meds = d.points.filter(p => p.ok).map(p => p.med).sort((a, b) => a - b), tops = d.points.filter(p => p.ok).map(p => p.max).sort((a, b) => a - b);
  const qp = v => v < 0 ? '–' : (v * 100).toFixed(v > 0.999 ? 1 : 2) + '%';
  h += `<div class="avail"><div>quality now<b>${qp(d.now)}</b></div><div>quality ${rg}<b>${qp(d.quality)}</b></div><div>typical<b>+${fmtMs(meds[Math.floor(meds.length / 2)] || 0)}</b></div><div>worst paths<b>+${fmtMs(tops[Math.floor(tops.length * 0.95)] || 0)}</b></div></div>`;
  h += `<div class="chart">${C.latencySVG(d, W, 170, { range: rg, marks })}</div>` +
    `<div class="legend2"><span><i class="gsmoke" style="opacity:.45;height:9px"></i>delay above normal, 10–90 % of the paths</span><span>median path, by share of paths not fine:</span>${C.LOSS_STEPS.map(([, col, l]) => `<span><i style="background:${col}"></i>${l}</span>`).join('')}${marks.length ? `<span><i class="gmark k-warn" style="height:9px"></i>problems</span>` : ''}</div>`;
  h += `<div class="muted" style="margin-top:6px">paths not fine (no answer, loss, or a jump above their normal)</div><div class="chart">${C.lossSVG(d, W, 60, { range: rg, marks, max: Math.min(1, Math.max(0.05, Math.ceil(Math.max(...d.points.map(p => p.loss)) * 1.15 * 20) / 20)) }) || ''}</div>`;
  h += `<div class="muted">${d.paths} paths · quality = share of path-minutes that answered, without loss and without a jump above their own normal` +
    (d.without?.length ? ` · <span title="set on their site pages">delay without ${esc(d.without.map(siteLabel).join(', '))}</span> (those paths count only for answers and loss)` : '') + `</div>`;
  h += `<label class="qopt" title="For a site with an unsteady line: its paths keep counting for answers and loss everywhere, but their delay stays out of the other sites' charts. This site's own chart is unchanged."><input type="checkbox" data-noq="${esc(id)}"${d.left_out ? ' checked' : ''}> leave this site's delay out of the other sites' charts</label>`;
  div.innerHTML = QHTML[key] = h;
}
document.addEventListener('change', async e => {
  const cb = e.target.closest('[data-noq]'); if (!cb) return;
  cb.disabled = true;
  const r = await fetch('api/v1/rules/' + encodeURIComponent('site:' + cb.dataset.noq), { method: 'PUT', headers: { 'X-Netmap': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(cb.checked ? { no_quality: true } : {}) }).catch(() => null);
  if (!r?.ok) { cb.checked = !cb.checked; cb.disabled = false; return; }
  Object.keys(QHTML).forEach(k => delete QHTML[k]); // every site's chart may change
  drawQuality();
});
function sitePanel(id) {
  const s = site(id), sv = S.sites.find(x => x.id === id);
  if (!s) return `<div class="empty-note">Unknown site.</div>`;
  let h = `<div class="muted"><a class="lnk" href="#">← overview</a></div><h2>${esc(s.label)}</h2><dl class="kv">` +
    (s.public_ip || s.public_name ? `<dt>public</dt><dd>${esc([s.public_ip, s.public_name].filter(Boolean).join(' · '))}</dd>` : '') +
    (s.router ? `<dt>router</dt><dd>${esc(hostLabel(s.router))}</dd>` : '') + (s.gateways?.length ? `<dt>gateways</dt><dd>${esc(s.gateways.map(hostLabel).join(', '))}</dd>` : '') +
    (s.ranges?.length ? `<dt>LAN</dt><dd>${esc(s.ranges.join(', '))}</dd>` : '') + `<dt>probes</dt><dd>${esc((sv?.probes || []).join(', ') || 'none')}</dd></dl>`;
  h += `<h3>Quality</h3><div id="squal" data-site="${esc(id)}">${QHTML[qkey(id)] || '<div class="muted">loading…</div>'}</div>`;
  const probs = S.problems.filter(p => p.state !== 'closed' && atSite(p, id));
  probs.sort(byProblem);
  if (probs.length) h += `<h3>Problems here</h3><div class="plist">${probs.map(problemCard).join('')}</div>`;
  const inet = S.internet[id];
  if (inet) h += `<h3>Internet from here</h3><div><span class="dot bg-${stCls(inet.state)}"></span>${esc(inet.state)} · ${inet.med ? esc(fmtMs(inet.med)) : '–'} median to ${inet.n} anchor paths</div>`;
  // hosts by role
  const hosts = Object.values(T.hosts || {}).filter(x => x.site === id && x.role !== 'client' && x.role !== 'ignore').sort((a, b) => a.label.localeCompare(b.label));
  h += `<h3>Hosts</h3><table class="lst"><tr><th>host</th><th>address</th><th>state</th></tr>` + hosts.map(x => {
    const st = x.off ? 'off' : S.hosts[x.id] || ''; // missing = no check for this host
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
    (x.kind === 'peer' ? `<dt>NetBird</dt><dd>${x.online ? 'connected' : 'disconnected'}</dd>` : '') + `</dl><div class="muted"><a class="lnk" href="internal#node=${encodeURIComponent(id)}">show on the internal map →</a></div>`;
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
  if (r.k === 'site') drawQuality();
}
$('#right').addEventListener('click', async e => {
  const qs = e.target.closest('[data-qscope]'), qr = e.target.closest('[data-qrange]');
  if (qs || qr) { if (qs) QSCOPE = qs.dataset.qscope; else QRANGE = qr.dataset.qrange; const div = $('#squal'); if (div && QHTML[qkey(div.dataset.site)]) div.innerHTML = QHTML[qkey(div.dataset.site)]; drawQuality(); return; }
  if (e.target.closest('[data-back]')) { history.back(); return; }
  const rb = e.target.closest('[data-range]');
  if (rb) { range = rb.dataset.range; document.querySelectorAll('#right .ranges button').forEach(b => b.classList.toggle('on', b.dataset.range === range)); drawGraph(); return; }
  const rt = e.target.closest('[data-retire]');
  if (rt) {
    if (!confirm(`Retire ${rt.dataset.label}? It counts as off until it answers again.`)) return;
    rt.disabled = true;
    const r = await fetch(`api/v1/problems/${rt.dataset.retire}/retire`, { method: 'POST', headers: { 'X-Netmap': '1' } });
    if (!r.ok) { rt.textContent = 'not retired: ' + (await r.text()).trim(); return; }
    location.hash = ''; load(true); return;
  }
  const ur = e.target.closest('[data-unretire]');
  if (ur) {
    e.stopPropagation(); ur.disabled = true;
    await fetch('api/v1/retired/' + encodeURIComponent(ur.dataset.unretire), { method: 'DELETE', headers: { 'X-Netmap': '1' } });
    load(true); return;
  }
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
      all.sort(byProblem);
      box.innerHTML = `<div class="sv-head"><h2>Problems, last 30 days</h2><span class="muted">${all.length}</span></div>` + (all.length ? `<div class="plist">${all.map(problemCard).join('')}</div>` : '<div class="empty-note">None.</div>');
    });
    return;
  }
}

// ---------- Checks / Services pages: every target in a list (left), one in full (right) ----------
// A target = one thing measured, with its checks from every probe that runs it (checks: same check id;
// services: the end-to-end checks + the backend + L4 ports of one service).
const FOLDER = { service: 'Services end to end', backend: 'Backends', local: 'Hosts', public: 'Between sites', mesh: 'Between sites', gateway: 'Between sites',
  routed: 'Between sites', partner: 'Between sites', dns: 'Between sites', anchor: 'Internet and the way in', isp: 'Internet and the way in', entry: 'Internet and the way in',
  l4: 'Proxy ports', extra: 'Extra checks', report: 'Probe reports' };
const FOLDER_ORDER = ['Services end to end', 'Backends', 'Hosts', 'Between sites', 'Internet and the way in', 'Proxy ports', 'Extra checks', 'Probe reports'];
const pct = v => v == null || v < 0 ? '–' : (v * 100).toFixed(2) + '%';
const PRANGES = ['3h', '1d', '7d', '30d', '180d', '1y', '5y'];
let CK = {}, TG = { page: '', list: [] }, PROBS = null, probsAt = 0, toDetail = false;
let OPEN = (() => { try { return JSON.parse(localStorage.getItem('netmap.checks.open') || '{}') || {}; } catch (e) { return {}; } })();
const saveOpen = () => { try { localStorage.setItem('netmap.checks.open', JSON.stringify(OPEN)); } catch (e) { } };
let LQ = '', LSTATE = '';
function sub2(c) { // second folder level
  if (c.kind === 'backend' || c.kind === 'local') return siteLabel(c.to || c.from);
  if (['public', 'mesh', 'gateway', 'routed', 'partner', 'dns'].includes(c.kind)) return 'to ' + siteLabel(c.to || c.subject);
  return '';
}
function targets(page) {
  CK = Object.fromEntries((CHECKS || []).map(c => [c.key, c]));
  if (page === 'services') return (T.services || []).filter(s => s.monitor).map(s => {
    const v = verdictFor(s), l4 = checksOf(c => c.kind === 'l4' && c.subject === s.domain);
    return { id: s.domain, name: s.domain, folder: '', sub: '', keys: [...v.e2e, ...v.be, ...l4].map(c => c.key), svc: s, verdict: v };
  });
  const m = new Map();
  (CHECKS || []).forEach(c => {
    let t = m.get(c.id);
    if (!t) m.set(c.id, t = { id: c.id, name: c.kind === 'report' ? 'Probe reports' : c.name, folder: FOLDER[c.kind] || 'Other', sub: sub2(c), keys: [] });
    t.keys.push(c.key);
  });
  return [...m.values()];
}
const tChecks = t => t.keys.map(k => CK[k]).filter(Boolean);
const tState = t => tChecks(t).reduce((a, c) => worst(a, c.verdict?.state || 'unknown'), '') || 'unknown';
function tUp(t) { const u = tChecks(t).map(c => SUM?.[c.key]?.up).filter(v => v != null && v >= 0); return u.length ? Math.min(...u) : -1; }
function tSpark(t) { // the probe that did worst over the day (lowest uptime, then the slowest)
  const cs = tChecks(t).filter(c => SUM?.[c.key]);
  cs.sort((a, b) => SUM[a.key].up - SUM[b.key].up || (b.verdict?.med || 0) - (a.verdict?.med || 0));
  return cs.length ? SUM[cs[0].key].spark : null;
}
function medText(cs) {
  const m = cs.map(c => c.verdict?.med).filter(v => v > 0).sort((a, b) => a - b);
  if (!m.length) { const e = cs.find(c => c.verdict?.err)?.verdict.err; return e ? e.slice(0, 40) : ''; }
  return m.length > 1 && m[m.length - 1] > m[0] * 1.25 + 1 ? fmtMs(m[0]) + ' – ' + fmtMs(m[m.length - 1]) : fmtMs(m[Math.floor(m.length / 2)]);
}
function trow(t, sel) {
  const cs = tChecks(t), st = tState(t), up = tUp(t);
  const main = t.svc ? cs.filter(c => c.kind === 'service') : cs; // a service's latency = end to end, not its backend
  const subl = [t.verdict?.bad ? t.verdict.text : main.length > 1 ? main.length + ' probes' : 'from ' + (main[0]?.probe || '–'), medText(main.length ? main : cs), up >= 0 ? pct(up) + ' 24h' : ''].filter(Boolean).join(' · ');
  const pd = cs.length > 1 ? `<span class="pd">${cs.map(c => `<i class="bg-${stCls(c.verdict?.state)}" title="${esc((c.kind === 'backend' && t.svc ? 'backend · ' : '') + c.probe + ': ' + (c.verdict?.state || 'unknown'))}"></i>`).join('')}</span>` : '';
  return `<div class="crow${t.id === sel ? ' sel' : ''}" data-t="${esc(t.id)}" tabindex="-1"><span class="dot bg-${stCls(st)}" title="${esc(st)}"></span><span class="ct"><span class="n">${esc(t.name)}</span><span class="s">${pd}${esc(subl)}</span></span>${SUM ? C.sparkSVG(tSpark(t), 110, 24) : '<span></span>'}</div>`;
}
const RANKN = { down: 4, degraded: 3, unknown: 1, unproven: 1, ok: 0 };
const byState = (a, b) => (RANKN[tState(b)] ?? 1) - (RANKN[tState(a)] ?? 1) || a.name.localeCompare(b.name);
function counts(list) {
  const n = {}; list.forEach(t => { const s = stCls(tState(t)); n[s] = (n[s] || 0) + 1; });
  return ['down', 'degraded', 'ok', 'unknown'].filter(x => n[x]).map(x => `<span class="gs"><span class="dot bg-${x}"></span>${n[x]}</span>`).join('');
}
function drawTargets(page, r) {
  const box = $('#listCard');
  if (!CHECKS) { box.innerHTML = '<div class="muted">loading…</div>'; return; }
  if (TG.page !== page) { LQ = ''; LSTATE = ''; }
  TG = { page, list: targets(page) };
  const q = LQ.toLowerCase();
  const match = t => (!LSTATE || (LSTATE === 'notok' ? stCls(tState(t)) !== 'ok' : stCls(tState(t)) === LSTATE)) &&
    (!q || (t.name + ' ' + t.id + ' ' + tChecks(t).map(c => c.probe + ' ' + (c.target || '')).join(' ')).toLowerCase().includes(q));
  const rows = TG.list.filter(match).sort(byState);
  const old = box.querySelector('.crows'), keep = old && box.dataset.page === page ? old.scrollTop : null;
  let h = `<div class="sv-head"><h2>${page === 'services' ? 'Services' : 'Checks'}</h2><span class="muted">${rows.length < TG.list.length ? rows.length + ' of ' : ''}${TG.list.length}${page === 'checks' ? ' targets · ' + CHECKS.length + ' checks' : ''}</span>${page === 'checks' ? `<span class="fold"><button class="small" data-fold="1" title="open every folder">expand</button><button class="small" data-fold="0" title="close every folder">collapse</button></span>` : ''}</div>` +
    `<div class="filters"><input id="lq" placeholder="filter" value="${esc(LQ)}" autocomplete="off"><select id="ls">${[['', 'all states'], ['notok', 'not ok'], ['down', 'down'], ['degraded', 'degraded'], ['unknown', 'no data / unproven'], ['ok', 'ok']].map(([o, l]) => `<option value="${o}"${o === LSTATE ? ' selected' : ''}>${l}</option>`).join('')}</select></div><div class="crows">`;
  if (!rows.length) h += `<div class="empty-note">Nothing matches.</div>`;
  else if (page === 'services') h += rows.map(t => trow(t, r.v)).join('');
  else {
    const filtered = !!(q || LSTATE);
    const isOpen = (k, list) => k in OPEN && !filtered ? OPEN[k] : filtered || list.some(t => t.id === r.v || ['down', 'degraded'].includes(stCls(tState(t))));
    FOLDER_ORDER.concat(['Other']).forEach(f => {
      const fl = rows.filter(t => t.folder === f); if (!fl.length) return;
      const o1 = isOpen(f, fl);
      h += `<div class="ghead${o1 ? ' open' : ''}" data-g="${esc(f)}"><span class="caret">▸</span><span class="gn">${esc(f)}</span><span class="gc">${counts(fl)}</span></div>`;
      if (!o1) return;
      const subs = [...new Set(fl.map(t => t.sub))].sort();
      if (subs.length === 1 && !subs[0]) { h += fl.map(t => trow(t, r.v)).join(''); return; }
      subs.forEach(sb => {
        const sl = fl.filter(t => t.sub === sb), k = f + '›' + sb, o2 = isOpen(k, sl);
        h += `<div class="ghead l2${o2 ? ' open' : ''}" data-g="${esc(k)}"><span class="caret">▸</span><span class="gn">${esc(sb || 'other')}</span><span class="gc">${counts(sl)}</span></div>`;
        if (o2) h += `<div class="gbody">${sl.map(t => trow(t, r.v)).join('')}</div>`;
      });
    });
  }
  const focus = document.activeElement?.id === 'lq';
  box.innerHTML = h + '</div>'; box.dataset.page = page;
  const cr = box.querySelector('.crows');
  if (keep != null) cr.scrollTop = keep;
  if (r.v && box.dataset.shown !== r.v) { box.dataset.shown = r.v; box.querySelector('.crow.sel')?.scrollIntoView({ block: 'nearest' }); }
  if (focus) { const f = $('#lq'); f.focus(); f.setSelectionRange(LQ.length, LQ.length); }
}
$('#listCard').addEventListener('input', e => {
  if (e.target.id === 'lq') LQ = e.target.value; else if (e.target.id === 'ls') LSTATE = e.target.value; else return;
  const p = listPage(); if (p) drawTargets(p, route());
});
$('#listCard').addEventListener('click', e => {
  const p = listPage(); if (!p) return;
  const fb = e.target.closest('[data-fold]');
  if (fb) { FOLDER_ORDER.forEach(f => { OPEN[f] = fb.dataset.fold === '1'; TG.list.filter(t => t.folder === f).forEach(t => { OPEN[f + '›' + t.sub] = fb.dataset.fold === '1'; }); }); saveOpen(); drawTargets(p, route()); return; }
  const g = e.target.closest('[data-g]');
  if (g) { OPEN[g.dataset.g] = !g.classList.contains('open'); saveOpen(); drawTargets(p, route()); return; }
  const row = e.target.closest('[data-t]');
  if (row) { const r = route(); toDetail = row.dataset.t !== r.v; location.hash = row.dataset.t === r.v ? pageHash(p) : pageHash(p, row.dataset.t); }
});
// ↑/↓ steps through the list, ←/→ through "seen from"
document.addEventListener('keydown', e => {
  const p = listPage(); if (!p || e.altKey || e.metaKey || e.ctrlKey || /^(INPUT|SELECT|TEXTAREA)$/.test(e.target.tagName)) return;
  const r = route();
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    const rows = [...document.querySelectorAll('#listCard .crow')]; if (!rows.length) return;
    const i = rows.findIndex(x => x.dataset.t === r.v), n = rows[i < 0 ? 0 : Math.max(0, Math.min(rows.length - 1, i + (e.key === 'ArrowDown' ? 1 : -1)))];
    e.preventDefault(); location.hash = pageHash(p, n.dataset.t); n.scrollIntoView({ block: 'nearest' });
  } else if ((e.key === 'ArrowLeft' || e.key === 'ArrowRight') && r.v) {
    const t = TG.list.find(x => x.id === r.v), keys = t ? [''].concat(tChecks(t).map(c => c.key)) : [];
    if (keys.length < 3) return; // one check: nothing to switch to
    const i = Math.max(0, keys.indexOf(r.sel)), n = keys[(i + (e.key === 'ArrowRight' ? 1 : -1) + keys.length) % keys.length];
    e.preventDefault(); location.hash = pageHash(p, r.v, n);
  } else if (e.key === 'Escape' && r.v) location.hash = pageHash(p);
});

async function problemsAll() {
  if (!PROBS || Date.now() - probsAt > 60000) { PROBS = await get('api/v1/problems?days=30').catch(() => PROBS || []); probsAt = Date.now(); PROBS.forEach(p => { p.explains ||= []; p.components ||= []; }); }
  return PROBS;
}
const probMark = p => ({ t0: Date.parse(p.opened || p.first_seen), t1: p.closed ? Date.parse(p.closed) : Date.now(), open: p.state !== 'closed', kind: p.kind === 'down' ? 'down' : p.kind === 'cert' ? 'cert' : p.kind === 'loss' ? 'loss' : 'latency' });
const chipLabel = (c, t) => (t.svc ? ({ backend: 'backend · ', l4: 'port · ' }[c.kind] || '') : '') + c.probe;
let pageSeq = 0;
async function drawTargetPage(page, r) {
  const right = $('#right'), seq = ++pageSeq;
  if (!CHECKS) { right.innerHTML = '<div class="muted">loading…</div>'; return; }
  const t = r.v && TG.list.find(x => x.id === r.v);
  if (!t) {
    const bad = TG.list.filter(x => ['down', 'degraded'].includes(stCls(tState(x))));
    right.innerHTML = `<h2>${page === 'services' ? 'Services' : 'Checks'}</h2><p class="muted">Pick one on the left (↑/↓ steps through the list, ←/→ through where it is seen from, Esc closes).</p>` +
      (r.v ? `<div class="empty-note">“${esc(r.v)}” is not checked (any more).</div>` : '') +
      `<h3>Needs a look (${bad.length})</h3>` + (bad.length ? `<div class="plist">${bad.sort(byState).map(x => `<div class="prob k-${stCls(tState(x)) === 'down' ? 'down' : 'latency'}" data-go="${esc(pageHash(page, x.id))}"><div class="pt">${esc(x.name)}</div><div class="ps">${esc(tChecks(x).filter(c => stCls(c.verdict?.state) !== 'ok').map(c => c.probe + ': ' + c.verdict?.state).join(', '))}</div></div>`).join('')}</div>` : '<div class="ok-banner">Everything is fine.</div>');
    right.dataset.key = location.hash; return;
  }
  const cs = tChecks(t), sel = cs.find(c => c.key === r.sel) || (cs.length === 1 ? cs[0] : null);
  const W = Math.max(320, right.clientWidth - 34);
  const html = sel ? await checkFull(t, cs, sel, W) : await targetAll(t, cs, W);
  if (seq !== pageSeq) return; // a newer page was asked for meanwhile
  const keep = right.dataset.key === location.hash ? right.scrollTop : 0;
  right.innerHTML = html; right.dataset.key = location.hash; right.scrollTop = keep;
  // phones: the page sits below the list – take the user there after picking a row
  if (toDetail) { toDetail = false; if (matchMedia('(max-width: 980px)').matches) right.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
}
function pageHead(t, cs, sel) {
  const st = sel ? sel.verdict?.state || 'unknown' : tState(t), page = listPage();
  let h = `<div class="dhead"><h2><span class="dot bg-${stCls(st)}"></span>${esc(t.name)}</h2><a class="xbtn" href="${pageHash(page)}" title="close (Esc)">×</a></div>`;
  const c = sel || cs[0];
  if (c) {
    const subj = host(c.subject) ? `<a class="lnk" href="#host=${esc(c.subject)}">host</a>` : site(c.subject) ? `<a class="lnk" href="#site=${esc(c.subject)}">site</a>` : '';
    h += `<div class="muted mono">${sel ? `${esc(sel.check_kind || '')} ${esc(sel.target || '')}${sel.port ? ':' + sel.port : ''} · every ${sel.interval} s · ${esc(KIND_LABEL[sel.kind] || sel.kind)}` : `${esc(KIND_LABEL[c.kind] || c.kind)} · ${cs.length} check${cs.length > 1 ? 's' : ''}`}${subj ? ' · ' + subj : ''}${t.svc?.backend ? ` · <a class="lnk" href="#host=${esc(t.svc.backend.host)}">backend host</a>` : ''}</div>`;
  }
  if (t.svc) h += `<div class="reason ${t.verdict.bad ? 'down' : 'ok'}"><b>${t.verdict.bad ? 'problem' : 'fine'}:</b> ${esc(t.verdict.text === 'fine' ? `works end to end from ${t.verdict.e2e.length} probes${t.verdict.be.length ? ', backend answers' : ''}` : t.verdict.text)} <span class="muted">· cluster ${esc(t.svc.cluster)}${t.svc.reaches ? '' : ' · login in front (checks stop at the proxy)'}</span></div>`;
  if (cs.length > 1) h += `<div class="from"><span class="muted">seen from</span><a class="fchip${sel ? '' : ' on'}" data-sel="" href="${pageHash(page, t.id)}">all</a>` +
    cs.map(c => `<a class="fchip${sel === c ? ' on' : ''}" data-sel="${esc(c.key)}" href="${pageHash(page, t.id, c.key)}" title="${esc(siteLabel(c.from))}"><span class="dot bg-${stCls(c.verdict?.state)}"></span>${esc(chipLabel(c, t))}</a>`).join('') + `</div>`;
  return h;
}
const rangeBar = () => `<div class="ranges">${PRANGES.map(x => `<button data-prange="${x}" class="${x === range ? 'on' : ''}">${x}</button>`).join('')}</div>`;
const COLORS = ['#5B9BD5', '#EF9F27', '#5DCAA5', '#D4537E', '#9B8CF0', '#97C459', '#F0997B', '#C9C96A'];
async function targetAll(t, cs, W) {
  const datas = await Promise.all(cs.map(c => get(`api/v1/series?key=${encodeURIComponent(c.key)}&range=${range}`).catch(() => null)));
  const lines = cs.map((c, i) => ({ d: datas[i], color: COLORS[i % COLORS.length], label: chipLabel(c, t) + ' (' + siteLabel(c.from) + ')' }));
  let h = pageHead(t, cs, null) + rangeBar();
  h += `<h3>Latency, median from each probe</h3><div class="chart">${C.linesSVG(lines, W, 210, { range })}</div><div class="legend2">${lines.map(l => `<span><i style="background:${l.color}"></i>${esc(l.label)}</span>`).join('')}</div>`;
  h += `<h3>From each probe</h3><table class="lst"><tr><th></th><th>from</th><th>state</th><th>now</th><th>normal</th><th>loss</th><th>uptime 24h</th><th>24 h</th></tr>` + cs.map((c, i) => {
    const v = c.verdict || {};
    return `<tr class="row" data-href="${pageHash(listPage(), t.id, c.key)}"><td><i class="sw" style="background:${COLORS[i % COLORS.length]}"></i></td><td>${esc(chipLabel(c, t))} <span class="muted">${esc(siteLabel(c.from))}</span></td><td>${vState(c)}</td><td class="mono">${v.med ? esc(fmtMs(v.med)) : esc((v.err || '–').slice(0, 30))}</td><td class="mono">${v.base ? esc(fmtMs(v.base)) : '–'}</td><td class="mono">${v.loss_pct != null && v.loss_pct >= 0 ? v.loss_pct.toFixed(1) + '%' : '–'}</td><td class="mono">${pct(SUM?.[c.key]?.up)}</td><td>${SUM ? C.sparkSVG(SUM[c.key]?.spark, 110, 22) : ''}</td></tr>`;
  }).join('') + '</table>';
  const probs = (await problemsAll()).filter(p => p.explains.some(k => t.keys.includes(k))).sort(byProblem);
  if (probs.length) h += `<h3>Problems it was part of (30 days)</h3><div class="plist">${probs.slice(0, 20).map(problemCard).join('')}</div>`;
  return h;
}
const routeMarks = routes => { const rts = (routes || []).filter(r => r.hops?.length); return rts.slice(1).map((r, i) => ({ t0: Date.parse(r.first), t1: Date.parse(r.first), kind: 'route', note: routeNote(rts[i], r) })); };
// routeNote: what changed between two traceroutes, hop by hop (up to three differences)
function routeNote(a, b) {
  const ah = a.hops || [], bh = b.hops || [], out = [];
  for (let i = 0; i < Math.max(ah.length, bh.length) && out.length < 3; i++) {
    const x = ah[i]?.ip || '*', y = bh[i]?.ip || '*';
    if (x !== y) out.push(`hop ${i + 1}: ${x} → ${y}`);
  }
  if (ah.length !== bh.length) out.push(`${ah.length} → ${bh.length} hops`);
  return out.join('\n');
}
async function checkFull(t, cs, c, W) {
  const [d, ser, probs] = await Promise.all([get('api/v1/check?key=' + encodeURIComponent(c.key)).catch(() => null), get(`api/v1/series?key=${encodeURIComponent(c.key)}&range=${range}`).catch(() => null), problemsAll()]);
  if (!d) return pageHead(t, cs, c) + `<div class="empty-note">This check is gone.</div>`;
  const v = d.verdict || {}, mine = probs.filter(p => p.explains.includes(c.key)).sort(byProblem), pmarks = mine.map(probMark);
  // route changes (the probe's traceroutes): a thin line where a new route was first seen, the change in its tooltip
  const rmarks = routeMarks(d.routes);
  const marks = pmarks.concat(rmarks);
  const lastOk = [...(d.recent || [])].reverse().find(o => o.ok), last = d.recent?.[d.recent.length - 1];
  const hops = d.routes?.length ? (d.routes[d.routes.length - 1].hops || []).length : 0;
  let h = pageHead(t, cs, c);
  h += `<div class="avail"><div>now<b>${last?.ok ? esc(fmtMs(last.med)) : last ? 'no answer' : '–'}</b></div><div>normal<b>${v.base ? esc(fmtMs(v.base)) : '–'}</b></div><div>loss<b>${v.loss_pct != null && v.loss_pct >= 0 ? v.loss_pct.toFixed(1) + '%' : '–'}</b></div>` +
    ['1d', '7d', '30d'].map(x => `<div>uptime ${x}<b>${pct(d.avail?.[x])}</b></div>`).join('') + (d.cert ? `<div>certificate<b>${esc(d.cert.slice(0, 10))}</b></div>` : '') + (hops ? `<div>route<b>${hops} hops</b></div>` : '') + `</div>`;
  const open = mine.filter(p => p.state !== 'closed');
  h += `<div class="reason ${stCls(v.state)}"><b>${esc(v.state || 'unknown')}:</b> ${open.length ? open.map(p => `<a class="lnk" href="#problem=${p.id}">${esc(p.title)}</a>`).join(', ') : v.err ? esc(v.err) : v.state === 'ok' ? 'all fine' : v.state === 'unproven' ? 'not proven to work from here yet' : 'no verdict yet'}${!last?.ok && lastOk ? ` <span class="muted">· last answer ${ago(lastOk.t)}</span>` : ''}</div>`;
  if (d.kind === 'report') return h + `<p class="muted">This path is the probe's reports reaching the core – no latency history.</p>`;
  h += rangeBar();
  const win = m => (m.open ? Date.now() : m.t1) >= Date.now() - C.RANGE_H[range] * 36e5;
  const inWin = pmarks.filter(win).length, rWin = rmarks.filter(win).length;
  h += `<h3>Latency</h3><div class="chart">${C.latencySVG(ser, W, 200, { range, marks })}</div>${C.latencyStats(ser)}` +
    `<div class="legend2"><span><i class="gsmoke" style="opacity:.45;height:9px"></i>spread of all pings</span><span>median by loss:</span>${C.LOSS_STEPS.map(([, col, l]) => `<span><i style="background:${col}"></i>${l}</span>`).join('')}<span><i class="gdown" style="height:9px"></i>no answer</span>${inWin ? `<span><i class="gmark k-warn" style="height:9px"></i><i class="gmark k-down" style="height:9px;margin-left:-2px"></i>problems (${inWin})</span>` : ''}${rWin ? `<span><i class="gmark k-route" style="height:9px;width:2px"></i>route changed (${rWin})</span>` : ''}</div>`;
  const jit = C.jitterSVG(ser, W, 110, { range, marks });
  if (jit) h += `<h3>Jitter</h3><div class="chart">${jit}</div><div class="legend2"><span><i class="gjw" style="height:9px"></i>slowest echo above the median</span><span><i class="gjt" style="height:9px"></i>typical scatter</span><span><i style="height:0;border-top:1px dashed var(--accent);width:14px"></i>usual level</span></div>`;
  h += `<h3>Packet loss</h3><div class="chart">${C.lossSVG(ser, W, 60, { range, marks }) || '<div class="muted" style="padding:10px">No data.</div>'}</div>`;
  if (mine.length) h += `<h3>Problems it was part of (30 days)</h3><div class="plist">${mine.slice(0, 20).map(problemCard).join('')}</div>`;
  h += `<h3>Path</h3><div class="chain">${d.path.map((x, i) => (i ? '<span class="ar">→</span>' : '') + `<span class="cp k-${esc(d.states[x] || '')}" title="${esc(x)}">${esc(d.labels[x] || x)}</span>`).join('')}</div>`;
  if (d.recent?.length) h += `<h3>Last results</h3><table class="lst"><tr><th>time</th><th>result</th></tr>` + d.recent.slice(-10).reverse().map(o => `<tr><td>${esc(new Date(o.t).toLocaleTimeString())}</td><td><span class="dot bg-${o.ok ? 'ok' : 'down'}"></span>${o.ok ? esc(fmtMs(o.med)) + (o.sent > 1 ? ` · ${o.recv}/${o.sent}` : '') + (o.status ? ' · HTTP ' + o.status : '') : esc(o.err || 'no answer')}</td></tr>`).join('') + `</table>`;
  if (d.routes?.length) {
    const lr = d.routes[d.routes.length - 1];
    h += `<h3>Route (since ${time(lr.first)}${d.routes.length > 1 ? `, ${d.routes.length - 1} earlier` : ''})</h3><div class="hops">${(lr.hops || []).map(x => `${String(x.ttl).padStart(2)}  ${x.ip ? esc(x.ip) + (x.rtt ? '  ' + x.rtt.toFixed(1) + ' ms' : '') + (x.name ? '  ' + esc(x.name) : '') : '*'}`).join('<br>')}</div>`;
    if (d.routes.length > 1) h += `<details><summary class="muted">earlier routes</summary>${d.routes.slice(0, -1).reverse().map(x => `<div class="muted" style="margin-top:6px">${time(x.first)} – ${time(x.last)}</div><div class="hops">${(x.hops || []).map(y => esc(y.ip || '*')).join(' → ')}</div>`).join('')}</details>`;
  }
  return h;
}
$('#right').addEventListener('click', e => {
  const p = listPage(); if (!p) return;
  const rb = e.target.closest('[data-prange]');
  if (rb) { range = rb.dataset.prange; drawTargetPage(p, route()); return; }
  const go = e.target.closest('[data-go]'); if (go) location.hash = go.dataset.go;
});
window.addEventListener('resize', () => { const p = listPage(); if (p) { clearTimeout(window.__rsz); window.__rsz = setTimeout(() => drawTargetPage(p, route()), 200); } });

load(true);
setInterval(() => { if (!document.hidden) load(); }, 30000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) load(); });
})();

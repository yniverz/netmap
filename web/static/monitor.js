// netmap monitoring view – no build step.
(() => {
'use strict';
const { INSTANT, jitterSVG, incMarkFor, esc, fmtMs, when, INC_LABEL, INC_ICON, dur, RANGES, RANGE_H, LOSS_STEPS, lossColor, incMark, rangeFor, axes, buckets, markSVG, latencySVG, latencyStats, lossSVG } = window.NetmapCharts;
const $ = s => document.querySelector(s);
const api = (p, o = {}) => fetch('api/' + p, { cache: 'no-store', ...o }).then(r => r.ok ? r.json() : Promise.reject(new Error('HTTP ' + r.status)));
const send = (method, p, body) => api(p, { method, headers: { 'X-Netmap': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
const pct = v => v == null || v < 0 ? '–' : (v * 100).toFixed(v >= 0.9995 ? 2 : 2) + '%';
const ago = t => { if (!t) return ''; const s = (Date.now() - new Date(t)) / 1000; return s < 90 ? Math.round(s) + ' s' : s < 5400 ? Math.round(s / 60) + ' min' : s < 129600 ? (s / 3600).toFixed(1) + ' h' : (s / 86400).toFixed(1) + ' days'; };
const KIND_LABEL = { down: 'down', up: 'up', latency: 'latency high', latency_ok: 'latency ok', loss: 'packet loss', loss_ok: 'loss ok', route: 'route changed', cert: 'certificate', cert_ok: 'certificate renewed', cleared: 'cleared', offline: 'offline', online: 'online' , shift: 'unusual latency', shift_ok: 'latency level normal', jitter: 'unusual jitter', jitter_ok: 'jitter normal', pattern: 'pattern changed', learned: 'pattern learned' , group: 'many checks at once', group_ok: 'checks back to normal' };
const KIND_ICON = { down: '🔴', up: '🟢', latency: '🟠', latency_ok: '🟢', loss: '🟠', loss_ok: '🟢', route: '🛣', cert: '🔐', cert_ok: '🟢', cleared: '⚪', offline: '⚪', online: '🟢' , shift: '🟡', shift_ok: '🟢', jitter: '🟡', jitter_ok: '🟢', pattern: '🔁', learned: '🧠' , group: '🟣', group_ok: '🟢' };
const incKey = i => i.check + '|' + (i.by === 'netbird' ? 'server' : i.by);
const RANK = { down: 4, degraded: 3, up: 2, offline: 1, unknown: 0 };
const PALETTE = ['#378ADD', '#D85A30', '#639922', '#7F77DD', '#BA7517', '#D4537E', '#0F6E56', '#993C1D'];

let OV = null, SET = null, DNSINFO = '';
function loadOpen() { try { return JSON.parse(localStorage.getItem('netmap.monitor.open') || '{}') || {}; } catch (e) { return {}; } }
function saveOpen() { try { localStorage.setItem('netmap.monitor.open', JSON.stringify(st.open)); } catch (e) { } }
const st = { runner: (() => { try { return localStorage.getItem('netmap.monitor.runner') || 'server'; } catch (e) { return 'server'; } })(), open: loadOpen(), tab: 'overview', sel: null, range: '1d', compare: new Set(), q: '', group: '', sort: 'state', states: new Set(), evKind: '', evProblem: false };
const keyOf = c => c.id + '|' + c.by;
const groupOf = id => id.split(':')[0];
// reverse-proxy service checks come in three layers (see the README)
const LAYER_SHORT = { front: 'front door', backend: 'backend', service: 'end to end', port: 'L4 port', public: 'public address', dns: 'DNS name' };
const LAYER_TEXT = {
  front: 'Front door of the proxy cluster: the public path up to the reverse proxy, through a service the proxy answers itself. Checked every minute for all services of the cluster.',
  backend: 'The service\'s backend, requested directly from netmap the way the proxy would (any answer below 500 = up). Checked every minute.',
  public: 'The public address this site\'s (or server\'s) NetBird peers connect from, as NetBird sees it – follows address changes. An address that never answered (ICMP blocked at the router) stays unknown and doesn\'t alert; its traceroute still shows the path.',
  dns: 'The public DNS name of this site or server (public_name in the overlay), looked up through the public resolvers every 2 minutes. Up while it points at one of the addresses NetBird sees the peers connect from. Shown as degraded right away when it points elsewhere, but alerts only after 30 minutes – dynamic DNS updaters take a while to follow an address change.',
  service: 'The domain end to end through the proxy: certificate and "this service works in the proxy". Every 2 minutes (every minute while it fails); its alerts wait while the front door or the backend is down.',
  port: 'A port the reverse proxy relays as an L4 service, on one instance of its proxy cluster (the box marked proxy_cluster in the overlay). Every minute; measured by a checker the service\'s allowed source ranges admit – a probe in that network when netmap may not reach it. For TCP the connection is held open 3 s: the proxy accepts first, then connects to the backend through the mesh and closes the connection when it can\'t, so "still open" means the relay works (a backend that silently drops packets only shows after the proxy\'s 30 s dial timeout – the backend check covers that). TLS ports: only "answers". Its alerts wait while the backend is down.',
};
const findCheck = k => (OV?.checks || []).find(c => keyOf(c) === k);
// ---------- checkers: netmap itself and mirror probes (a second vantage point) ----------
const runnerName = r => r === 'server' || r === 'netbird' ? 'netmap' : r;
function runners() {
  const s = new Set(['server']);
  (OV?.checks || []).forEach(c => { if (c.mirror) s.add(c.by); });
  return [...s];
}
// netmap's view also lists checks only probes can reach; a mirror's view is exactly its own results
const inView = c => st.runner === 'server' ? !c.mirror : c.by === st.runner;
function setRunner(r) { st.runner = r; try { localStorage.setItem('netmap.monitor.runner', r); } catch (e) { } }
function runnerBar() {
  const rs = runners();
  if (rs.length < 2) return '';
  return `<div class="runbar"><span class="muted">Seen from</span>${rs.map(r => {
    const seen = r === 'server' ? null : OV.probes?.[r], silent = seen && Date.now() - Date.parse(seen) > 600e3;
    const down = (OV.checks || []).filter(c => (r === 'server' ? !c.mirror : c.by === r) && c.state === 'down').length;
    return `<button data-runner="${esc(r)}" class="${r === st.runner ? 'on' : ''}" title="${r === 'server' ? 'netmap itself' : 'probe ' + esc(r) + (seen ? ', last results ' + ago(seen) + ' ago' : '')}">${esc(runnerName(r))}${down ? ` <span class="dot down"></span>${down}` : ''}${silent ? ' <span class="bad">silent</span>' : ''}</button>`;
  }).join('')}</div>`;
}
// phones: charts are drawn at the width they're shown at (desktop keeps 760, scaled by the browser)
const PHONE = matchMedia('(max-width: 760px)');
const cw = el => PHONE.matches ? Math.max(300, Math.round((typeof el === 'string' ? $(el) : el)?.clientWidth || 340)) : 760;

// ---------- routing ----------
function route() {
  const [h, query = ''] = location.hash.slice(1).split('?');
  const [tab, ...rest] = h.split('/');
  st.tab = tab === 'events' ? 'incidents' : ['overview', 'checks', 'incidents', 'settings'].includes(tab) ? tab : 'overview';
  if (st.tab === 'checks') {
    const r = rest.length ? decodeURIComponent(rest.join('/')) : null;
    st.folder = r && r.startsWith('~') ? r.slice(1) : null; // a folder: #checks/~Stuttgart›tower-cluster
    st.sel = r && !st.folder ? r : null;
    // the state filter lives in the URL: #checks?state=degraded (plain #checks = no filter)
    const sf = new URLSearchParams(query).get('state');
    st.states = new Set(sf ? sf.split(',').filter(x => RANK[x] != null) : []);
  }
  // links from alerts: ?at=<start ms>[&end=<ms>] – the check in the range that fits, the incident shaded;
  // in the incidents tab the incident is unfolded and highlighted. Taken once, then dropped from the URL.
  const at = +new URLSearchParams(query).get('at'), end = +new URLSearchParams(query).get('end');
  if (at) {
    if (st.tab === 'checks' && st.sel) {
      st.range = rangeFor(new Date(at).toISOString());
      st.mark = { t0: at, t1: end || Date.now(), open: !end };
      history.replaceState(null, '', '#checks/' + encodeURIComponent(st.sel) + stateQuery());
    } else if (st.tab === 'incidents') { st.incAt = at; history.replaceState(null, '', '#incidents'); }
  }
  // phones: a selected check / folder replaces the list; the list keeps its scroll position
  const sel = st.tab === 'checks' && !!(st.sel || st.folder), was = document.body.classList.contains('msel');
  if (sel && !was) listScroll = scrollY;
  document.body.classList.toggle('msel', sel);
  if (PHONE.matches && sel !== was) requestAnimationFrame(() => scrollTo(0, sel ? 0 : listScroll));
  document.querySelectorAll('#mtabs a').forEach(a => a.classList.toggle('on', a.dataset.t === st.tab));
  document.querySelectorAll('.view').forEach(v => v.classList.toggle('on', v.id === 'v-' + st.tab));
  render();
}
let listScroll = 0;
window.addEventListener('hashchange', route);
const stateQuery = () => st.states.size ? '?state=' + [...st.states].join(',') : '';
function openCheck(k) {
  const h = '#checks/' + encodeURIComponent(k) + stateQuery();
  if (location.hash === h) { st.sel = k; render(); } else location.hash = h;
}
function deselect() { st.sel = null; st.folder = null; st.mark = null; location.hash = 'checks' + stateQuery(); }
function openFolder(k) {
  const h = '#checks/' + encodeURIComponent('~' + k) + stateQuery();
  if (location.hash === h) { st.folder = k; st.sel = null; render(); } else location.hash = h;
}
// the checks in a folder (key "site" or "site›host")
function folderChecks(k) {
  const [g1, g2] = k.split('›');
  return (OV?.checks || []).filter(c => { const [a = 'Other', b = ''] = c.group || []; return a === g1 && (g2 === undefined || b === g2); });
}
function syncHash() { // keep the URL in step with the filter without re-routing
  const base = 'checks' + (st.sel ? '/' + encodeURIComponent(st.sel) : st.folder ? '/' + encodeURIComponent('~' + st.folder) : '');
  history.replaceState(null, '', '#' + base + stateQuery());
}

// ---------- loading ----------
async function load() {
  try {
    OV = await api('monitor/overview');
    if (!ANALYST) ANALYST = await api('monitor/analyst').catch(() => ({ enabled: false }));
    DNSINFO = (OV.dns || []).join(', ');
    $('#status').textContent = `${OV.checks.filter(c => !c.mirror).length} checks · updated ${new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
    $('#status').classList.remove('bad');
  } catch (e) { $('#status').textContent = 'monitoring unavailable: ' + e.message; $('#status').classList.add('bad'); return; }
  render(true);
}
function render(refresh) {
  if (!OV) return;
  if (st.tab === 'overview') renderOverview();
  if (st.tab === 'checks') { renderChecks(); if (!refresh || st.sel || st.folder || !$('#cdetail').innerHTML.trim()) renderDetail(refresh); }
  if (st.tab === 'incidents' && (!refresh || (!st.incLog && !incPast.before))) renderIncidents();
  if (st.tab === 'settings' && !refresh) renderSettings();
}

// ---------- overview ----------
function renderOverview() {
  // "Now" = every open incident (folded like the Incidents tab) + check problems without one yet (a first failed check)
  const now = (OV.incidents?.current || []).filter(i => i.kind !== 'offline');
  const covered = new Set(now.flatMap(i => i.kind === 'group' ? (i.members || []).map(memberKey) : [incKey(i)]));
  if (!runners().includes(st.runner)) setRunner('server');
  const view = OV.checks.filter(inView), c = {};
  view.forEach(x => c[x.state] = (c[x.state] || 0) + 1);
  const problems = view.filter(x => x.state !== 'offline' && ((x.alerts || []).length || x.state === 'down') && !covered.has(keyOf(x)));
  const openCount = incRows(now, true, OV.incidents?.events).length + problems.length;
  const n = OV.notify || {};
  let h = runnerBar() + '<div class="tiles">' + ['down', 'degraded', 'up', 'offline', 'unknown'].map(s =>
    `<div class="tile ${s}" data-state="${s}"><div class="v">${c[s] || 0}</div><div class="l">${s}</div></div>`).join('') +
    `<div class="tile" data-goto="incidents"><div class="v">${openCount}</div><div class="l">open problems</div></div>` +
    `<div class="tile"><div class="v ${n.last_error ? 'bad' : n.via ? 'ok' : 'muted'}" style="font-size:15px;padding:6px 0">${n.via ? esc(n.via) : 'no alerts'}</div><div class="l">${n.last_error ? 'last send failed' : n.last_ok ? 'last sent ' + ago(n.last_ok) + ' ago' : n.via ? 'nothing sent yet' : 'set NETMAP_TELEGRAM_*'}</div></div></div>`;
  h += '<h3>Now <a class="more" href="#incidents">all incidents →</a></h3>';
  if (now.length) h += '<div class="card">' + incRows(now, true, OV.incidents?.events).map(x => x.html).join('') + '</div>';
  h += problems.length ? `<div class="card"><table class="t"><tr><th>check</th><th>state</th><th>alerts</th><th>since</th><th>now</th></tr>` + problems.map(x =>
    `<tr class="click" data-k="${esc(keyOf(x))}"><td><span class="dot ${x.state}"></span> ${esc(x.name)} <span class="muted">· ${esc(runnerName(x.by))}</span></td><td>${esc(x.state)}</td><td>${(x.alerts || []).map(a => `<span class="badge warn">${esc(KIND_LABEL[a] || a)}</span>`).join(' ')}<div class="muted" style="font-size:12px">${esc(x.reason || '')}</div></td><td>${x.since ? ago(x.since) : ''}</td><td class="mono">${x.last?.received ? fmtMs(x.last.med) : esc((x.last?.error || '').slice(0, 50))}</td></tr>`).join('') + '</table></div>'
    : now.length ? '' : '<div class="card muted">Nothing wrong right now.</div>';
  const resolved = incRows((OV.incidents?.past || []).filter(i => i.kind !== 'offline'), false, OV.incidents?.events).slice(0, 6);
  h += '<h3>Recently resolved <a class="more" href="#incidents">all incidents →</a></h3><div class="card">' + (resolved.length ? resolved.map(x => x.html).join('') : '<span class="muted">Nothing resolved yet.</span>') + '</div>';
  const slow = view.filter(x => x.last?.received && x.kind === 'ping').sort((a, b) => b.last.med - a.last.med).slice(0, 8);
  h += '<h3>Highest latency now</h3><div class="card"><table class="t">' + slow.map(x =>
    `<tr class="click" data-k="${esc(keyOf(x))}"><td>${esc(x.name)}</td><td class="mono">${fmtMs(x.last.med)}</td><td>${x.baseline ? '<span class="muted">normal ' + fmtMs(x.baseline) + '</span>' : ''}</td><td>${sparkSVG(x.spark, 120, 22)}</td></tr>`).join('') + '</table></div>';
  if ((OV.unchecked || []).length) h += `<h3>Not checked directly <span class="cnt">${OV.unchecked.length}</span></h3><div class="card"><div class="muted" style="margin-bottom:6px">Service backends netmap may not reach from where it runs – covered only by their end-to-end check.</div><table class="t">` +
    OV.unchecked.map(u => `<tr><td>${esc(u.domain)}</td><td class="mono">${esc(u.target)}</td><td class="muted">${esc(u.reason)}</td></tr>`).join('') + '</table></div>';
  $('#v-overview').innerHTML = h;
}
// the incident whose shading lies under a click in a chart (the narrowest one when they overlap)
function pickChartIncident(svg, clientX) {
  let best = null;
  svg.querySelectorAll('rect.gmark[data-mark]').forEach(r => {
    const b = r.getBoundingClientRect();
    if (clientX >= b.left - 3 && clientX <= b.right + 3 && (!best || b.width < best.w)) best = { t0: +r.dataset.mark, w: b.width };
  });
  if (!best) return false;
  document.querySelectorAll('#cdetail rect.gmark[data-mark]').forEach(r => r.classList.toggle('sel', Math.abs(+r.dataset.mark - best.t0) < 1500));
  const rows = [...document.querySelectorAll('#devents [data-start], #devents [data-gstart]')];
  const row = rows.find(x => Math.abs(Date.parse(x.dataset.start || x.dataset.gstart) - best.t0) < 1500);
  if (!row) return true;
  document.querySelectorAll('#devents .flash').forEach(x => x.classList.remove('flash'));
  for (let d = row.tagName === 'SUMMARY' ? row.parentElement : row.closest('details'); d; d = d.parentElement.closest('details')) d.open = true;
  void row.offsetWidth; // restart the highlight animation
  row.classList.add('flash');
  row.scrollIntoView({ block: 'center', behavior: 'smooth' });
  return true;
}
// incidents referenced by "this is expected…" buttons
const INCREG = [];
const reg = list => { INCREG.push(list); return INCREG.length - 1; };
const anomalous = i => i.kind === 'shift' || i.kind === 'jitter';
const expectBtn = list => `<button class="xpect" data-expect="${reg(list)}" title="mark as a known, recurring pattern – it then no longer alerts, but a missing or changed occurrence will">this is expected…</button>`;
// ---------- incident analyses (an optional language model explains incidents) ----------
let ANALYST = null; // {enabled, backends}
const ANA_SEEN = new Set(); // jobs already shown in this render (one analysis can cover several incidents)
const incId = i => `${i.check}|${i.by}|${i.kind}|${Math.floor(Date.parse(i.start) / 1000)}`;
const CONF = { high: 'up', medium: 'warn', low: 'warn', unclear: '' };
function linkNames(text, links) {
  let h = esc(text);
  Object.entries(links || {}).sort((a, b) => b[0].length - a[0].length).forEach(([name, node]) => {
    h = h.split(esc(name)).join(`<a href="./#node=${encodeURIComponent(node)}" title="show on the map">${esc(name)}</a>`);
  });
  return h;
}
let ANA_IN_EVENT = false; // rows inside an event: its analysis is shown once, under the event
function anaBlock(i) {
  if (ANA_IN_EVENT) return '';
  if (!ANALYST?.enabled || st.tab === 'overview' || INSTANT.has(i.kind) || i.kind === 'offline' || i.by === 'netbird') return '';
  const a = i.analysis;
  if (!a) return `<div class="ana"><button class="anabtn" data-analyse="${esc(incId(i))}" title="ask the analysis backend what most likely caused this">explain</button></div>`;
  if (a.status !== 'done') {
    const what = a.status === 'running' ? 'analysing…' : a.status === 'queued' ? 'analysis queued' : 'analysis ' + a.status;
    const why = a.waiting || a.error || '';
    return `<div class="ana muted">🧠 ${esc(what)}${a.backend ? ' (' + esc(a.backend) + ')' : ''}${why ? ' – ' + esc(why) : ''}${a.status === 'failed' || a.status === 'expired' ? ` <button class="anabtn" data-analyse="${esc(incId(i))}">try again</button>` : ''}</div>`;
  }
  if (ANA_SEEN.has(a.job)) return `<div class="ana muted">🧠 ${esc(a.summary)} <span class="muted">(same analysis as above)</span></div>`;
  ANA_SEEN.add(a.job);
  const meta = [a.backend + (a.model ? ' · ' + a.model : ''), a.runtime_s ? Math.round(a.runtime_s) + ' s' : '', a.pseudonymized ? 'names replaced before sending' : 'sent with real names',
    a.incidents > 1 ? `covers ${a.incidents} incidents` : '', a.interim ? 'made while it was still open' : '', a.finished ? when(a.finished) : ''].filter(Boolean).join(' · ');
  return `<details class="ana"><summary>🧠 <span class="badge ${CONF[a.confidence] || ''}">${esc(a.confidence || '?')}</span> ${linkNames(a.summary, a.links)}</summary>
    <div class="anab"><p>${linkNames(a.cause, a.links)}</p>
    ${(a.evidence || []).length ? `<div class="muted">Evidence</div><ul>${a.evidence.map(x => `<li>${linkNames(x, a.links)}</li>`).join('')}</ul>` : ''}
    ${(a.next_steps || []).length ? `<div class="muted">To check</div><ul>${a.next_steps.map(x => `<li>${linkNames(x, a.links)}</li>`).join('')}</ul>` : ''}
    ${a.warn ? `<div class="warnt">⚠ ${esc(a.warn)}</div>` : ''}
    <div class="muted anam">${esc(meta)} · <a href="api/monitor/analyses/${encodeURIComponent(a.job)}/prompt" target="_blank" rel="noopener">what the model saw</a> · <button class="anabtn" data-analyse="${esc(incId(i))}">analyse again</button>
    <span class="muted"> – a likely cause, not a proof</span></div></div></details>`;
}
// ---------- events: incidents at the same time that touch the same place (server-side grouping) ----------
const KIND_ORDER = ['down', 'loss', 'latency', 'group', 'cert', 'shift', 'jitter', 'offline', 'route'];
// one row per event (2+ visible members), the rest as before (same-kind clusters); returns [{html, t}] in list order
function incRows(list, now, evs) {
  evs = evs || {};
  const items = [], byEv = new Map();
  list.forEach(i => {
    const e = i.event && evs[i.event];
    if (!e) { items.push({ inc: i }); return; }
    if (!byEv.has(i.event)) { const it = { ev: e, members: [] }; byEv.set(i.event, it); items.push(it); }
    byEv.get(i.event).members.push(i);
  });
  const out = [];
  let buf = [];
  const flush = () => { clusters(buf).forEach(c => out.push({ html: clusterRow(c, now), t: c[0].end || c[0].start })); buf = []; };
  items.forEach(x => {
    if (x.inc) { buf.push(x.inc); return; }
    if (x.members.length < 2) { buf.push(...x.members); return; }
    flush();
    out.push({ html: eventRow(x.ev, x.members, now), t: x.ev.end || x.ev.start });
  });
  flush();
  return out;
}
function eventRow(e, ms, now) {
  ms = [...ms].sort((a, b) => Date.parse(a.start) - Date.parse(b.start));
  const ana = anaBlock(ms.find(i => i.analysis?.status === 'done') || ms.find(i => i.analysis && i.kind !== 'route') || ms.find(i => i.kind !== 'route') || ms[0]);
  const kinds = Object.entries(e.kinds || {}).sort((a, b) => KIND_ORDER.indexOf(a[0]) - KIND_ORDER.indexOf(b[0]))
    .map(([k, n]) => `${n} ${INC_LABEL[k] || k}`).join(' · ');
  const t0 = Date.parse(e.start), t1 = e.end ? Date.parse(e.end) : 0;
  const right = now ? `<b>for ${dur(Date.now() - t0)}</b><div class="muted">since ${when(e.start)}</div>`
    : t1 ? `<b>${dur(t1 - t0)}</b><div class="muted">${when(e.start)} – ${new Date(t1).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</div>` : `<b>ended</b><div class="muted">from ${when(e.start)}</div>`;
  const sev = e.worst === 'down' ? 'down' : now ? 'warn' : '';
  return `<details class="incg evt"><summary class="inc ${now ? '' : 'past'}" data-gstart="${esc(e.start)}"><span class="ic">${INC_ICON[e.worst] || ''}</span>
    <div class="ib"><div class="it"><b>${esc(e.title)}</b> <span class="badge ${sev}">${Math.max(e.count || 0, ms.length)} incidents${now ? '' : ' · resolved'}</span><span class="muted fold1">▸ show</span></div>
    <div class="im">${esc(kinds)} · seen by ${esc((e.runners || []).join(', '))}${(e.sites || []).length > 1 ? ' · ' + esc(e.sites.join(', ')) : ''}</div></div>
    <div class="iw">${right}</div></summary><div class="incg-body">${eventBody(ms, now)}</div></details>${outAna(ana)}`;
}
function eventBody(ms, now) {
  ANA_IN_EVENT = true;
  try { return clusters(ms).map(c => clusterRow(c, now)).join(''); } finally { ANA_IN_EVENT = false; }
}
// a "many checks at once" incident: one row, unfolds to its checks (each opens its chart at that time)
const memberKey = mb => mb.check + '|' + (mb.by === 'netbird' ? 'server' : mb.by);
function groupIncRow(i, now) {
  const ms = i.members || [], t0 = Date.parse(i.start), t1 = i.end ? Date.parse(i.end) : 0;
  const right = now ? `<b>for ${dur(Date.now() - t0)}</b><div class="muted">since ${when(i.start)}</div>`
    : t1 ? `<b>${dur(t1 - t0)}</b><div class="muted">${when(i.start)} – ${new Date(t1).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</div>` : `<b>ended</b><div class="muted">from ${when(i.start)}</div>`;
  const refs = ms.map(mb => ({ check: mb.check, by: mb.by, kind: mb.kind, start: i.start, end: i.end, name: mb.name }));
  return `<details class="incg"><summary class="inc ${now ? '' : 'past'}" data-gstart="${esc(i.start)}"><span class="ic">${INC_ICON.group}</span>
    <div class="ib"><div class="it"><b>${ms.length} checks at once</b> <span class="badge ${now ? 'warn' : ''}">${esc(INC_LABEL.group)}${now ? '' : ' · resolved'}</span><span class="muted fold1">▸ show</span>${refs.length ? expectBtn(refs) : ''}</div><div class="im">${esc(i.start_msg)}</div></div>
    <div class="iw">${right}</div></summary><div class="incg-body">${ms.map(mb => `<div class="inc ${now ? '' : 'past'}" data-k="${esc(memberKey(mb))}" data-start="${esc(mb.from || i.start)}"${(mb.to || i.end) ? ` data-end="${esc(mb.to || i.end)}"` : ''}><span class="ic">${INC_ICON[mb.kind] || ''}</span><div class="ib"><div class="it"><b>${esc(mb.name)}</b> <span class="badge">${esc(INC_LABEL[mb.kind] || mb.kind)}</span></div></div><div class="iw">${mb.from ? `<div class="muted" title="when this check itself was unusual – the incident lasts as long as several checks are">unusual ${new Date(mb.from).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })} – ${mb.to ? new Date(mb.to).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : 'now'}</div>` : ''}</div></div>`).join('')}</div></details>${outAna(anaBlock(i))}`;
}
const outAna = h => h ? `<div class="ana-out">${h}</div>` : '';
function incRowNow(i) {
  if (i.kind === 'group') return groupIncRow(i, true);
  return `<div class="inc" data-k="${esc(incKey(i))}" data-start="${esc(i.start)}"><span class="ic">${INC_ICON[i.kind] || ''}</span>
    <div class="ib"><div class="it"><b>${esc(i.name)}</b> <span class="badge ${i.kind === 'down' ? 'down' : 'warn'}">${esc(INC_LABEL[i.kind] || i.kind)}</span>${i.by !== 'server' && i.by !== 'netbird' ? ` <span class="muted">from ${esc(i.by)}</span>` : ''}${anomalous(i) ? expectBtn([i]) : ''}</div><div class="im">${esc(i.start_msg)}</div>${anaBlock(i)}</div>
    <div class="iw"><b>for ${dur(Date.now() - Date.parse(i.start))}</b><div class="muted">since ${when(i.start)}</div></div></div>`;
}
function incRowPast(i) {
  if (i.kind === 'group') return groupIncRow(i, false);
  const t0 = Date.parse(i.start), t1 = i.end ? Date.parse(i.end) : 0;
  let right;
  if (INSTANT.has(i.kind)) right = `<div class="muted">${when(i.start)}</div>`;
  else if (!t1) right = `<b>ended</b><div class="muted">from ${when(i.start)} · end not recorded</div>`;
  else right = `<b>${dur(t1 - t0)}</b><div class="muted">${when(i.start)} – ${new Date(t1).toDateString() === new Date(t0).toDateString() ? new Date(t1).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : when(i.end)}</div>`;
  const what = INSTANT.has(i.kind) ? i.start_msg : i.cleared && i.end_msg ? i.end_msg : i.start_msg;
  return `<div class="inc past" data-k="${esc(incKey(i))}" data-start="${esc(i.start)}" data-end="${esc(i.end || i.start)}"><span class="ic">${INC_ICON[i.kind] || ''}</span>
    <div class="ib"><div class="it"><b>${esc(i.name)}</b> <span class="badge">${INSTANT.has(i.kind) ? esc(INC_LABEL[i.kind] || i.kind) : esc(INC_LABEL[i.kind] || i.kind) + (i.kind === 'offline' ? '' : i.cleared ? ' · cleared' : ' · resolved')}</span>${anomalous(i) && !(i.end_msg || '').includes('marked as expected') ? expectBtn([i]) : ''}</div><div class="im">${esc(what)}</div>${anaBlock(i)}</div>
    <div class="iw">${right}</div></div>`;
}
function evRow(e) {
  return `<div class="ev ${e.problem ? '' : 'ok'}" data-k="${esc(e.check + '|' + (e.by === 'netbird' ? 'server' : e.by))}"><span class="t">${when(e.time)}</span><span>${KIND_ICON[e.kind] || ''}</span><span class="m">${esc(e.message)}${e.notified ? ' <span class="muted">· sent</span>' : ''}</span></div>`;
}

// ---------- checks list ----------
function renderChecks() {
  if (!runners().includes(st.runner)) setRunner('server');
  $('#crunners').innerHTML = runnerBar();
  const counts = {};
  OV.checks.filter(inView).forEach(c => counts[c.state] = (counts[c.state] || 0) + 1);
  const filtered = st.states.size || st.q || st.group;
  $('#cstates').innerHTML = ['down', 'degraded', 'up', 'offline', 'unknown'].filter(s => counts[s] || st.states.has(s)).map(s =>
    `<button data-s="${s}" class="${st.states.has(s) ? 'on' : ''}"><span class="dot ${s}"></span> ${s} ${counts[s] || 0}</button>`).join('') +
    (filtered ? `<button data-clear-filters="1" class="clearf">× clear filters</button>` : '') +
    (st.compare.size ? `<button data-clear-compare="1">clear compare (${st.compare.size})</button>` : '') +
    `<span class="fold"><button data-fold="open" title="open all folders">expand</button><button data-fold="close" title="close all folders">collapse</button></span>`;
  const q = st.q.toLowerCase();
  let rows = OV.checks.filter(c => inView(c) && (!q || (c.name + ' ' + c.target).toLowerCase().includes(q)) && (!st.group || groupOf(c.id) === st.group) && (!st.states.size || st.states.has(c.state)));
  const rank = { down: 4, degraded: 3, up: 2, offline: 1, unknown: 0 };
  // latency sorts: checks without an answer have no latency and always go last
  const lat = c => c.last?.received ? c.last.med : null, loss = c => c.last ? c.last.loss : 0;
  const byLat = dir => (a, b) => { const x = lat(a), y = lat(b); return x == null ? (y == null ? 0 : 1) : y == null ? -1 : dir * (x - y); };
  const sorts = { state: (a, b) => rank[b.state] - rank[a.state] || a.name.localeCompare(b.name), name: (a, b) => a.name.localeCompare(b.name),
    lat: byLat(1), latdesc: byLat(-1), loss: (a, b) => loss(b) - loss(a), avail: (a, b) => (a.avail?.['1d'] ?? 2) - (b.avail?.['1d'] ?? 2) };
  if (!sorts[st.sort]) st.sort = 'state';
  rows.sort(sorts[st.sort]);
  // a check selected from elsewhere (incident, gallery, link) opens its folders, even collapsed ones
  if (st.sel && st.revealed !== st.sel) {
    const c = findCheck(st.sel);
    if (c) {
      const [a = 'Other', b = ''] = c.group || [];
      st.open[a] = true; if (b) st.open[a + '›' + b] = true; saveOpen();
      if (!rows.includes(c) && (st.q || st.group || st.states.size)) { st.q = ''; st.group = ''; st.states.clear(); $('#cq').value = ''; $('#cgroup').value = ''; syncHash(); return renderChecks(); }
    }
  }
  const crow = c => {
    const k = keyOf(c);
    const sub = [(LAYER_SHORT[c.layer] || c.kind) + (c.port ? ' :' + c.port : ''), c.layer === 'public' ? c.public_name : '', c.by, c.last?.received ? fmtMs(c.last.med) : (c.last?.error || '').slice(0, 30), c.last?.loss > 0 && c.last.loss < 1 ? Math.round(c.last.loss * 100) + '% loss' : '', c.avail?.['1d'] >= 0 ? pct(c.avail['1d']) + ' 24h' : ''].filter(Boolean).join(' · ');
    return `<div class="crow ${k === st.sel ? 'sel' : ''}" data-k="${esc(k)}"><span class="dot ${c.state}" title="${esc(c.state + (c.reason ? ': ' + c.reason : ''))}"></span><span><div class="n">${esc(c.name)}${c.muted_until ? ' 🔕' : ''}</div><div class="s">${esc(sub)}</div></span>${sparkSVG(c.spark, 110, 24)}</div>`;
  };
  if (!rows.length) { $('#crows').innerHTML = `<div class="muted" style="padding:12px">No checks match${filtered ? ` the filter${st.states.size ? ' (state: ' + esc([...st.states].join(', ')) + ')' : ''}. <button class="btn" data-clear-filters="1">clear filters</button>` : '.'}</div>`; return; }
  // folders from the map: site › host (derived on the server, no configuration)
  const tree = new Map();
  rows.forEach(c => {
    const [g1 = 'Other', g2 = ''] = c.group || [];
    if (!tree.has(g1)) tree.set(g1, new Map());
    const sub = tree.get(g1);
    if (!sub.has(g2)) sub.set(g2, []);
    sub.get(g2).push(c);
  });
  const summary = list => {
    const n = {}; list.forEach(c => n[c.state] = (n[c.state] || 0) + 1);
    return ['down', 'degraded', 'up', 'offline', 'unknown'].filter(x => n[x]).map(x => `<span class="gs ${x}"><span class="dot ${x}"></span>${n[x]}</span>`).join('');
  };
  const isOpen = (key, list) => key in st.open ? st.open[key] : !!(q || st.states.size || list.some(c => keyOf(c) === st.sel || c.state === 'down' || c.state === 'degraded'));
  // folders follow the chosen sort: a folder ranks like its best-ranked check (the rows are already
  // sorted, so that is its first one); "name" sorts the folders by their own name
  const order = (a, b) => (st.sort === 'name' ? 0 : sorts[st.sort](a[1][0], b[1][0])) || a[0].localeCompare(b[0]);
  let h = '';
  [...tree].map(([g1, sub]) => [g1, [...sub.values()].flat().sort(sorts[st.sort]), sub]).sort(order).forEach(([g1, all, sub]) => {
    const k1 = g1, o1 = isOpen(k1, all);
    h += `<div class="ghead l1 ${o1 ? 'open' : ''} ${st.folder === k1 ? 'fsel' : ''}" data-g="${esc(k1)}"><span class="caret">▸</span><span class="gn">${esc(g1)}${folderMark(k1)}</span><span class="gc" data-gsel="${esc(k1)}" title="charts of all checks in this folder">${summary(all)}</span></div>`;
    if (!o1) return;
    // single checks and sub-folders are sorted together (a sub-folder ranks like its first check)
    const subs = [...sub], flatten = subs.length === 1 && subs[0][1].length < 4;
    const entries = [];
    subs.forEach(([g2, list]) => { if (!g2 || flatten) list.forEach(c => entries.push({ c, name: c.name })); else entries.push({ g2, list, c: list[0], name: g2 }); });
    entries.sort((a, b) => (st.sort === 'name' ? 0 : sorts[st.sort](a.c, b.c)) || a.name.localeCompare(b.name));
    entries.forEach(e => {
      if (!e.g2) { h += crow(e.c); return; }
      const k2 = g1 + '›' + e.g2, o2 = isOpen(k2, e.list);
      h += `<div class="ghead l2 ${o2 ? 'open' : ''} ${st.folder === k2 ? 'fsel' : ''}" data-g="${esc(k2)}"><span class="caret">▸</span><span class="gn">${esc(e.g2)}${folderMark(k2)}</span><span class="gc" data-gsel="${esc(k2)}" title="charts of all checks in this folder">${summary(e.list)}</span></div>`;
      if (o2) h += `<div class="gbody">${e.list.map(crow).join('')}</div>`;
    });
  });
  $('#crows').innerHTML = h;
  if (st.sel && st.revealed !== st.sel) {
    st.revealed = st.sel;
    const row = document.querySelector(`#crows .crow[data-k="${CSS.escape(st.sel)}"]`);
    if (row) row.scrollIntoView({ block: 'nearest' });
  }
}
function sparkSVG(sp, W, H) {
  if (!sp || !sp.length) return '';
  const vals = sp.filter(v => v >= 0), max = Math.max(1, ...vals) * 1.15, n = sp.length, bw = W / n;
  let s = `<svg class="spark" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">`;
  sp.forEach((v, i) => {
    if (v === -1) s += `<rect x="${i * bw}" y="0" width="${bw}" height="${H}" class="gdown"/>`;
    else if (v >= 0) { const y = H - 2 - v / max * (H - 4); s += `<rect x="${i * bw}" y="${y}" width="${Math.max(1, bw - 0.5)}" height="2" fill="var(--accent)"/>`; }
  });
  return s + '</svg>';
}

// ---------- alert rules for a check or a folder, for all checkers or one ("seen from") ----------
// Layers, least specific first: site folder, host folder, the check – each for all checkers, then for one.
// The most specific value set wins (the server resolves the same way, settings.go effective()).
const SEP = '›';
const folderKeysOf = g => (g || []).slice(0, 2).map((_, i) => g.slice(0, i + 1).join(SEP));
const folderLabel = k => k.split(SEP).join(' › ');
function ruleLayers(id, group, by) {
  const out = [], F = SET?.folders || {}, C = SET?.checks || {};
  const add = (e, what) => { if (!e) return; out.push({ what, r: e }); if (by && e.by?.[by]) out.push({ what: what + ' – seen from ' + runnerName(by), r: e.by[by] }); };
  folderKeysOf(group).forEach(k => add(F[k], 'folder ' + folderLabel(k)));
  if (id) add(C[id], 'this check');
  return out;
}
// what applies before (without) the level being edited: value + where it comes from
function inheritedRules(layers) {
  const v = { notify: [null, 'default'], latency_min_ms: [0, 'default'], no_anomaly: [false, 'default'], no_route: [false, 'default'] };
  layers.forEach(({ what, r }) => {
    if (r.notify != null) v.notify = [r.notify, what];
    if (r.latency_min_ms > 0) v.latency_min_ms = [r.latency_min_ms, what];
    if (r.no_anomaly != null) v.no_anomaly = [r.no_anomaly, what];
    if (r.no_route != null) v.no_route = [r.no_route, what];
  });
  return v;
}
// target: {kind: 'check'|'folder', key, group, http, ping, runners}; scope: '' = all checkers, else a runner
function rulesCard(t, scope) {
  const map = t.kind === 'check' ? SET?.checks || {} : SET?.folders || {};
  const entry = map[t.key] || {}, cur = (scope ? entry.by?.[scope] : entry) || {};
  // the layers above the one edited: for a folder its parent folder (+ the parent's rule for this checker),
  // for a check its folders; on the same level the "all checkers" rule sits above the per-checker one
  const above = ruleLayers(null, t.kind === 'check' ? t.group : t.key.includes(SEP) ? [t.key.split(SEP)[0]] : [], scope);
  if (scope) above.push({ what: t.kind === 'check' ? 'this check' : 'this folder', r: entry });
  const inh = inheritedRules(above);
  const from = w => w === 'default' ? 'default' : w;
  const onoff = b => b ? 'off' : 'on'; // no_* flags: true = alerts off
  const tri = (id, val, [iv, iw], label, tip) => `<label title="${esc(tip)}">${label} <select id="${id}">
      <option value="">inherit (${onoff(iv)} – ${esc(from(iw))})</option>
      <option value="on" ${val === false ? 'selected' : ''}>on</option><option value="off" ${val === true ? 'selected' : ''}>off</option></select></label>`;
  const marginDef = inh.latency_min_ms[0] || (t.http ? SET?.latency_min_ms_http : SET?.latency_min_ms);
  const rs = t.runners || [];
  let h = '';
  if (rs.length > 1) h += `<div class="runbar small"><span class="muted">For</span><button data-rscope="" class="${scope ? '' : 'on'}" title="the rules for every checker">all checkers</button>${rs.map(r => {
    const own = !!(entry.by?.[r]);
    return `<button data-rscope="${esc(r)}" class="${scope === r ? 'on' : ''}" title="only what ${esc(runnerName(r))} sees – beats the rule for all checkers">seen from ${esc(runnerName(r))}${own ? ' •' : ''}</button>`;
  }).join('')}</div>`;
  if (!scope) {
    const muted = entry.mute_until && Date.parse(entry.mute_until) > Date.now();
    h += `<div class="toggles2"><span>Mute notifications${t.kind === 'folder' ? ' of every check here' : ''}:</span>${[[60, '1 h'], [480, '8 h'], [1440, '1 day'], [10080, '7 days'], [0, 'unmute']].map(([m, l]) => `<button class="btn" data-mute="${m}">${l}</button>`).join('')}${muted ? `<span class="muted">muted until ${when(entry.mute_until)}</span>` : ''}</div>`;
  }
  const nv = cur.notify, ni = inh.notify;
  h += `<div class="toggles2"><label>Notifications <select id="cs-notify"><option value="">inherit (${ni[0] === false ? 'never' : 'normal'} – ${esc(from(ni[1]))})</option><option value="true" ${nv === true ? 'selected' : ''}>normal</option><option value="false" ${nv === false ? 'selected' : ''}>never</option></select></label>
    <label title="a latency alert needs the median above normal × ${SET?.latency_factor ?? 2} and at least this far above normal. The normal level is learned per checker.">Latency alert at least <input id="cs-lat" type="number" min="0" step="1" style="width:70px" value="${cur.latency_min_ms || ''}" placeholder="${esc(marginDef ?? '')}"> ms above normal${inh.latency_min_ms[0] ? ` <span class="muted">(inherited from ${esc(inh.latency_min_ms[1])})</span>` : ''}</label>
    ${tri('cs-noanom', cur.no_anomaly, inh.no_anomaly, 'Latency alerts', 'off = no latency incidents – neither "latency high" nor unusual latency / jitter (down and packet-loss alerts stay). For laptops and phones, whose latency depends on where they are.')}
    ${t.ping ? tri('cs-noroute', cur.no_route, inh.no_route, 'Route alerts', 'off = no "route changed" incidents – the route and its history are still recorded and shown') : ''}
    <button class="btn primary" id="cs-save">Save</button><span id="cs-msg" class="muted"></span></div>`;
  const notes = [];
  if (!scope) rs.forEach(r => { if (entry.by?.[r]) notes.push(`${runnerName(r)} has its own rule here`); });
  if (t.kind === 'folder') notes.push('applies to every check in this folder' + (t.key.includes(SEP) ? '' : ' and its sub-folders') + '; a check\'s or sub-folder\'s own setting wins');
  if (notes.length) h += `<div class="muted" style="font-size:12px">${esc(notes.join(' · '))}</div>`;
  return h;
}
function rulesTarget() {
  if (st.folder) {
    const cs = folderChecks(st.folder);
    return { kind: 'folder', key: st.folder, runners: [...new Set(cs.map(c => c.by))], http: false, ping: cs.some(c => c.kind === 'ping') };
  }
  const c = st.sel && findCheck(st.sel); if (!c) return null;
  return { kind: 'check', key: c.id, group: c.group, http: c.kind === 'http', ping: c.kind === 'ping', runners: [...new Set((OV?.checks || []).filter(x => x.id === c.id).map(x => x.by))] };
}
function rulesHtml() {
  const t = rulesTarget(); if (!t) return '';
  if (st.rscope && !t.runners.includes(st.rscope)) st.rscope = '';
  return rulesCard(t, st.rscope || '');
}
function renderRules() { const el = $('#rules'); if (el) el.innerHTML = rulesHtml(); }
// a marker on a folder's row: muted / own alert rules
function folderMark(k) {
  const f = SET?.folders?.[k]; if (!f) return '';
  const muted = f.mute_until && Date.parse(f.mute_until) > Date.now();
  const rules = f.notify != null || f.latency_min_ms || f.no_anomaly != null || f.no_route != null || Object.keys(f.by || {}).length;
  return (muted ? ' <span title="notifications muted">🔕</span>' : '') + (rules ? ' <span class="muted" title="this folder has its own alert rules">⚙</span>' : '');
}
async function saveRules() {
  const t = rulesTarget(); if (!t) return;
  SET = SET || await api('monitor/settings');
  const mk = t.kind === 'check' ? 'checks' : 'folders';
  SET[mk] = SET[mk] || {};
  const entry = SET[mk][t.key] || {}, scope = st.rscope || '';
  let r = entry;
  if (scope) { entry.by = entry.by || {}; r = entry.by[scope] = entry.by[scope] || {}; }
  const v = $('#cs-notify').value, lat = parseFloat($('#cs-lat').value), tri = id => { const x = $(id)?.value; return x === 'off' ? true : x === 'on' ? false : undefined; };
  r.notify = v === '' ? undefined : v === 'true';
  r.latency_min_ms = isNaN(lat) || lat <= 0 ? undefined : lat;
  r.no_anomaly = tri('#cs-noanom');
  r.no_route = tri('#cs-noroute');
  SET[mk][t.key] = entry;
  try { SET = await send('PUT', 'monitor/settings', SET); $('#cs-msg').textContent = 'saved'; renderRules(); load(); } catch (err) { $('#cs-msg').textContent = err.message; }
}

// the settings tab's list of every folder and check with its own rules or a mute
function ruleText(r) {
  const p = [];
  if (r.notify === false) p.push('no notifications'); else if (r.notify === true) p.push('notifications on');
  if (r.latency_min_ms) p.push(`latency alert from +${r.latency_min_ms} ms`);
  if (r.no_anomaly === true) p.push('latency alerts off'); else if (r.no_anomaly === false) p.push('latency alerts on');
  if (r.no_route === true) p.push('route alerts off'); else if (r.no_route === false) p.push('route alerts on');
  return p;
}
function ownRulesList() {
  const row = (label, href, e) => {
    const p = ruleText(e);
    if (e.mute_until && Date.parse(e.mute_until) > Date.now()) p.unshift('muted until ' + when(e.mute_until));
    Object.entries(e.by || {}).forEach(([r, x]) => { const t = ruleText(x); if (t.length) p.push(`seen from ${runnerName(r)}: ${t.join(', ')}`); });
    return p.length ? `<div><a href="${href}">${esc(label)}</a> <span class="muted">– ${esc(p.join('; '))}</span></div>` : '';
  };
  const f = Object.entries(SET.folders || {}).sort(([a], [b]) => a.localeCompare(b)).map(([k, e]) => row('📁 ' + folderLabel(k), '#checks/' + encodeURIComponent('~' + k), e));
  const c = Object.entries(SET.checks || {}).sort(([a], [b]) => a.localeCompare(b)).map(([id, e]) => {
    const x = (OV?.checks || []).find(o => o.id === id);
    return row(x ? x.name : id, x ? '#checks/' + encodeURIComponent(keyOf(x)) : '#checks', e);
  });
  return f.concat(c).join('') || '<span class="muted">none</span>';
}
// ---------- detail ----------
const seriesCache = {};
async function series(k, range) {
  const c = findCheck(k); if (!c) return null;
  const ck = k + '|' + range, hit = seriesCache[ck];
  if (hit && Date.now() - hit.at < 60000) return hit.data;
  try { const d = await api(`series?check=${encodeURIComponent(c.id)}&by=${encodeURIComponent(c.by)}&range=${range}`); seriesCache[ck] = { at: Date.now(), data: d }; return d; }
  catch (e) { return null; }
}
async function renderDetail(refresh) {
  const box = $('#cdetail');
  const c = st.sel && findCheck(st.sel);
  if (st.folder) return renderFolder(box, refresh);
  if (!c) return renderGallery(box);
  if (runners().length > 1) { const r = c.mirror ? c.by : 'server'; if (r !== st.runner) { setRunner(r); renderChecks(); } }
  if (refresh && box.dataset.shown === st.sel && box.dataset.shownRange === st.range) { updateDetailHead(c); return drawCheck(c, box, true); }
  box.dataset.shown = st.sel; box.dataset.shownRange = st.range;
  let h = `<div id="dhead"></div>`;
  h += `<div class="ranges">${RANGES.map(r => `<button data-range="${r}" class="${r === st.range ? 'on' : ''}">${r}</button>`).join('')}</div>`;
  h += `<h3>Latency</h3><div class="chart" id="ch-lat"><div class="muted" style="padding:10px">loading…</div></div>`;
  h += `<div id="ch-stats"></div><div class="legend2"><span><i class="gsmoke" style="opacity:.45;height:9px"></i>spread of all pings</span><span>median by loss:</span>${LOSS_STEPS.map(([, c, l]) => `<span><i style="background:${c}"></i>${l}</span>`).join('')}<span><i class="gdown" style="height:9px"></i>no answer</span><span id="ch-inclegend"></span></div>`;
  h += `<h3>Jitter</h3><div class="chart" id="ch-jit"></div><div class="legend2"><span><i class="gjw" style="height:9px"></i>slowest echo above the median</span><span><i class="gjt" style="height:9px"></i>typical scatter (what "unusual jitter" judges)</span><span><i class="gusual" style="height:0;border-top:1px dashed var(--accent);width:14px"></i>usual level</span><span><i class="gclip" style="width:8px;height:6px;clip-path:polygon(0 100%,100% 100%,50% 0)"></i>above the scale</span></div>`;
  h += `<h3>Packet loss</h3><div class="chart" id="ch-loss"></div>`;
  h += `<h3>Compare</h3><div id="cmp"></div>`;
  if (c.kind === 'ping') h += `<h3>Route</h3><div id="route" class="card"><span class="muted">loading…</span></div>`;
  h += `<h3>Incidents</h3><div id="devents" class="card"><span class="muted">loading…</span></div>`;
  h += `<h3>Alert settings for this check</h3><div class="card" id="rules">${rulesHtml()}</div>`;
  box.innerHTML = h;
  updateDetailHead(c);
  return drawCheck(c, box, false);
}
async function drawCheck(c, box, refresh) {
  const [d, inc] = await Promise.all([series(st.sel, st.range), api(`monitor/incidents?check=${encodeURIComponent(c.id)}&limit=100`).catch(() => null)]);
  if (box.dataset.shown !== keyOf(c) || !$('#ch-lat')) return;
  const mine = inc ? inc.current.concat(inc.past).filter(i => i.by === c.by || i.by === 'netbird') : [];
  const marks = mine.map(i => { const mk = incMarkFor(i, c.id, false); mk.sel = !!st.mark && Math.abs(mk.t0 - st.mark.t0) < 1000; return mk; });
  if (st.mark && !marks.some(m => m.sel)) marks.push({ ...st.mark, sel: true });
  const t0 = Date.now() - RANGE_H[st.range] * 36e5, inWindow = marks.filter(m => (m.open ? Date.now() : m.t1) >= t0).length;
  $('#ch-lat').innerHTML = latencySVG(d, cw('#ch-lat'), 190, { range: st.range, marks });
  $('#ch-stats').innerHTML = latencyStats(d);
  $('#ch-loss').innerHTML = lossSVG(d, cw('#ch-loss'), 60, { range: st.range, marks });
  $('#ch-jit').innerHTML = jitterSVG(d, cw('#ch-jit'), 110, { range: st.range, marks }) || '<div class="muted" style="padding:10px">No data in this range yet.</div>';
  $('#ch-inclegend').innerHTML = (inWindow ? `<span><i class="gmark k-warn" style="height:9px"></i><i class="gmark k-down" style="height:9px;margin-left:-2px"></i>incidents (${inWindow}) <span class="muted">– click one in the chart to find it below</span></span>` : '') +
    (st.mark ? ` <span><i class="gmark k-warn sel" style="height:9px"></i>selected <button class="linkbtn" data-unmark="1">clear</button></span>` : '');
  $('#devents').innerHTML = mine.length ? inc.current.filter(i => mine.includes(i)).map(incRowNow).concat(inc.past.filter(i => mine.includes(i)).map(incRowPast)).join('') : '<span class="muted">No incidents for this check.</span>';
  renderCompare();
  if (c.kind === 'ping' && !refresh) api(`monitor/route?check=${encodeURIComponent(c.id)}&by=${encodeURIComponent(c.by)}`).then(renderRoute).catch(() => $('#route').innerHTML = '<span class="muted">no route data</span>');
}
// a folder: all its checks – their medians on top of each other, then one chart per check
async function renderFolder(box, refresh) {
  const fk = st.folder, cs = folderChecks(fk);
  if (refresh && box.dataset.shown === '~' + fk && box.dataset.shownRange === st.range && box.dataset.keys === cs.map(keyOf).join(',')) return fillFolder(box, cs, fk);
  box.dataset.shown = '~' + fk; box.dataset.shownRange = st.range; box.dataset.keys = cs.map(keyOf).join(',');
  if (!cs.length) { box.innerHTML = `<h2>${esc(fk.replace('›', ' › '))}<button class="xbtn" data-deselect="1">×</button></h2><p class="muted">No checks in this folder.</p>`; return; }
  const n = {}; cs.forEach(c => n[c.state] = (n[c.state] || 0) + 1);
  const states = ['down', 'degraded', 'up', 'offline', 'unknown'].filter(x => n[x]).map(x => `<span class="badge ${x}">${n[x]} ${x}</span>`).join('');
  // the overlay shows up to 10 lines: checks with problems first, then the slowest
  const lat = c => c.last?.received ? c.last.med : -1;
  const pick = [...cs].sort((a, b) => RANK[b.state] - RANK[a.state] || lat(b) - lat(a)).slice(0, 10);
  let h = `<div id="dhead"><h2>📁 ${esc(fk.replace('›', ' › '))}<button class="xbtn" data-deselect="1" title="close (or click the folder's summary again)">×</button></h2>
    <div class="badges">${states}<span class="badge">${cs.length} checks</span></div></div>`;
  h += `<div class="ranges">${RANGES.map(r => `<button data-range="${r}" class="${r === st.range ? 'on' : ''}">${r}</button>`).join('')}</div>`;
  h += `<h3>Medians on top of each other${cs.length > pick.length ? ` <span class="cnt">(${pick.length} of ${cs.length}: problems first, then the slowest)</span>` : ''}</h3><div id="fcmp"><div class="muted" style="padding:10px">loading…</div></div>`;
  h += `<h3>Each check</h3><div class="fgrid">` + cs.map((c, i) => `<div class="fcard" data-k="${esc(keyOf(c))}" title="open this check">
      <div class="ft"><span class="dot ${c.state}"></span><b>${esc(c.name)}</b><span class="muted">${esc(c.kind)}${c.port ? ' :' + c.port : ''} · ${c.last?.received ? fmtMs(c.last.med) : esc((c.last?.error || '–').slice(0, 30))}</span></div>
      <div class="chart" id="fc-${i}"><div class="muted" style="padding:8px">loading…</div></div></div>`).join('') + '</div>';
  h += `<h3>Alert settings for this folder</h3><div class="card" id="rules">${rulesHtml()}</div>`;
  box.innerHTML = h;
  return fillFolder(box, cs, fk);
}
async function fillFolder(box, cs, fk) {
  const lat = c => c.last?.received ? c.last.med : -1;
  const pick = [...cs].sort((a, b) => RANK[b.state] - RANK[a.state] || lat(b) - lat(a)).slice(0, 10);
  const [data, inc] = await Promise.all([Promise.all(cs.map(c => series(keyOf(c), st.range))), api('monitor/incidents?limit=300').catch(() => null)]);
  if (box.dataset.shown !== '~' + fk) return;
  const all = inc ? inc.current.concat(inc.past) : [];
  cs.forEach((c, i) => {
    const el = $('#fc-' + i); if (!el) return;
    const marks = all.filter(x => (x.check === c.id || x.kind === 'group' && (x.members || []).some(mb => mb.check === c.id)) && (x.by === c.by || x.by === 'netbird')).map(x => incMarkFor(x, c.id, false));
    el.innerHTML = latencySVG(data[i], cw(el), 130, { range: st.range, marks });
  });
  const pk = pick.map(keyOf);
  $('#fcmp').innerHTML = linesSVG(pk, pk.map(k => data[cs.findIndex(c => keyOf(c) === k)]));
}

// with no check selected: the latest incidents, each in the smallest range that fits it
async function renderGallery(box) {
  box.dataset.shown = ''; box.dataset.shownRange = '';
  const hint = '<p class="muted">Pick a check on the left (click it again to close it). Alt+click further checks to compare them.</p>';
  box.innerHTML = '<h3>Recent incidents</h3>' + hint + '<p class="muted">loading…</p>';
  const r = await api('monitor/incidents?limit=60').catch(() => null);
  if (st.sel || st.tab !== 'checks') return; // something got selected meanwhile
  const cl = clusters(r ? r.current.concat(r.past).filter(i => i.kind !== 'offline') : []).slice(0, 6);
  if (!cl.length) { box.innerHTML = '<h3>Recent incidents</h3>' + hint + '<div class="card muted">No incidents yet – nothing to show.</div>'; return; }
  box.innerHTML = '<h3>Recent incidents</h3>' + hint + cl.map((c, n) => {
    const i = c[0], range = rangeFor(i.start), open = !i.end && !INSTANT.has(i.kind), ck = i.kind === 'group' && i.members?.length ? memberKey(i.members[0]) : incKey(i);
    const span = i.kind === 'route' ? when(i.start) : open ? `since ${when(i.start)} · for ${dur(Date.now() - Date.parse(i.start))}` : `${when(i.start)} · ${dur(Date.parse(i.end) - Date.parse(i.start))}`;
    return `<div class="gcard" data-k="${esc(ck)}" data-start="${esc(i.start)}"${i.end ? ` data-end="${esc(i.end)}"` : ''}>
      <div class="gtitle"><span>${INC_ICON[i.kind] || ''}</span><b>${esc(i.kind === 'group' ? `${(i.members || []).length} checks at once (chart: ${i.members?.[0]?.name || ''})` : i.name)}</b><span class="badge ${open ? (i.kind === 'down' ? 'down' : 'warn') : ''}">${esc(INC_LABEL[i.kind] || i.kind)}${open ? '' : i.kind === 'route' ? '' : ' · resolved'}</span>${c.length > 1 ? `<span class="muted">+${c.length - 1} other check${c.length > 2 ? 's' : ''} at the same time</span>` : ''}<span class="grow"></span><span class="muted">${esc(span)} · ${range}</span></div>
      <div class="chart" id="gc-${n}"><div class="muted" style="padding:10px">loading…</div></div></div>`;
  }).join('');
  cl.forEach((c, n) => {
    const i = c[0], range = rangeFor(i.start), ck = i.kind === 'group' && i.members?.length ? memberKey(i.members[0]) : incKey(i);
    series(ck, range).then(d => { const el = $('#gc-' + n); if (el) el.innerHTML = latencySVG(d, cw(el), 120, { range, marks: [incMark(i, true)] }); });
  });
}
// the same check as every runner sees it – the quickest way to tell where a problem is
function seenFrom(c) {
  const same = (OV?.checks || []).filter(x => x.id === c.id).sort((a, b) => (a.by !== 'server') - (b.by !== 'server') || a.by.localeCompare(b.by));
  if (same.length < 2) return '';
  return `<div class="runbar small"><span class="muted">Seen from</span>${same.map(x => `<button data-k="${esc(keyOf(x))}" class="${x.by === c.by ? 'on' : ''}" title="${esc(x.reason || x.state)}"><span class="dot ${x.state}"></span> ${esc(runnerName(x.by))}${x.last?.received ? ` <span class="muted">${fmtMs(x.last.med)}</span>` : ''}</button>`).join('')}</div>`;
}
// public address ↔ DNS name: each check names the other (overlay public_name)
function publicNameLine(c) {
  const all = OV?.checks || [];
  if (c.layer === 'public' && c.public_name) {
    const d = all.find(x => x.kind === 'dns' && x.target === c.public_name);
    const how = !d ? (c.target === c.public_name ? ' – the address is looked up through this name' : '')
      : ` · DNS <span class="dot ${d.state}"></span> <button class="linkbtn" data-k="${esc(keyOf(d))}">${d.state === 'up' ? 'points to this address' : d.state === 'unknown' ? 'not checked yet' : 'points elsewhere'}</button>`;
    return `<div class="reason">reached from outside as <b class="mono">${esc(c.public_name)}</b>${how}</div>`;
  }
  if (c.kind === 'dns') {
    const p = all.find(x => x.layer === 'public' && x.public_name === c.target);
    return `<div class="reason">should point to ${esc((c.expect || []).join(' or '))}${p ? ` – <button class="linkbtn" data-k="${esc(keyOf(p))}">${esc(p.name)}</button>` : ''}</div>`;
  }
  return '';
}
function updateDetailHead(c) {
  const el = $('#dhead'); if (!el) return;
  const l = c.last || {};
  el.innerHTML = `<h2><span class="dot ${c.state}"></span> ${esc(c.name)}<button class="xbtn" data-deselect="1" title="close (or click the check in the list again)">×</button></h2>
    <div class="muted mono">${esc(c.kind)} ${esc(c.target)}${c.port ? ':' + c.port : ''}${c.host ? ' (Host: ' + esc(c.host) + ')' : ''} · every ${c.interval} s · by ${esc(c.by)}${c.node ? ` · <a href="./#node=${encodeURIComponent(c.node)}">on the map</a>` : ''}</div>
    ${seenFrom(c)}
    ${publicNameLine(c)}
    ${LAYER_TEXT[c.layer] ? `<div class="muted" style="font-size:12px;margin-top:2px">${LAYER_TEXT[c.layer]}</div>` : ''}
    <div class="badges"><span class="badge ${c.state}">${esc(c.state)}</span>${(c.alerts || []).filter(a => a !== c.state).map(a => `<span class="badge warn">${esc(KIND_LABEL[a] || a)}</span>`).join('')}${c.muted_until ? `<span class="badge">muted until ${when(c.muted_until)}</span>` : ''}${c.since ? `<span class="badge down">down for ${ago(c.since)}</span>` : ''}</div>
    <div class="avail"><div>now<b>${l.received ? fmtMs(l.med) : '–'}</b></div><div>normal (24 h)<b>${fmtMs(c.baseline)}</b></div><div>loss<b>${l.sent ? Math.round(l.loss * 100) + '%' : '–'}</b></div>${['1d', '7d', '30d'].map(r => `<div>uptime ${r}<b>${pct(c.avail?.[r])}</b></div>`).join('')}${l.cert_expiry ? `<div>certificate<b>${esc(l.cert_expiry.slice(0, 10))}</b></div>` : ''}${c.route_hops ? `<div>route<b>${c.route_hops} hops</b></div>` : ''}</div>
    ${c.reason ? `<div class="reason ${c.state}"><b>${esc(c.state)}:</b> ${esc(c.reason)}</div>` : ''}
    ${l.error && !(c.reason || '').includes(l.error) ? `<div class="muted">last error: ${esc(l.error)}</div>` : ''}`;
}
// SmokePing-style: per display bucket, every value of the points in it (min / median / max of each
// minute) is stacked as grey "smoke" (darker towards the middle), the median is a line coloured by loss.
// overlaid medians of several checks (one line each)
function linesSVG(keys, data, W = cw('.cdetail .chart'), H = 190) {
  const L = 38, B = 16, t1 = Date.now(), t0 = t1 - RANGE_H[st.range] * 36e5;
  const all = data.flatMap(d => (d?.points || []).filter(p => p.ok).map(p => p.med)).sort((a, b) => a - b);
  const ymax = Math.max(1, all.length ? all[Math.floor(all.length * 0.98)] * 1.2 : 1);
  const x = t => L + (t - t0) / (t1 - t0) * (W - L), y = v => (H - B) - Math.min(v, ymax) / ymax * (H - B - 6);
  let s = `<div class="chart"><svg viewBox="0 0 ${W} ${H}">` + axes(W, H, L, B, t0, t1, ymax, 'ms');
  data.forEach((d, i) => {
    let path = '', pen = false;
    (d?.points || []).forEach(p => { const xx = x(Date.parse(p.t)); if (xx < L || !p.ok) { pen = false; return; } path += (pen ? 'L' : 'M') + xx.toFixed(1) + ',' + y(p.med).toFixed(1); pen = true; });
    s += `<path d="${path}" fill="none" stroke="${PALETTE[i % PALETTE.length]}" stroke-width="1.5"><title>${esc(findCheck(keys[i])?.name || keys[i])}</title></path>`;
  });
  return s + '</svg></div><div class="legend2">' + keys.map((k, i) => `<span><i style="background:${PALETTE[i % PALETTE.length]}"></i>${esc(findCheck(k)?.name || k)}</span>`).join('') + '</div>';
}
async function renderCompare() {
  const el = $('#cmp'); if (!el) return;
  const keys = [st.sel, ...[...st.compare].filter(k => k !== st.sel)].slice(0, 8);
  if (keys.length < 2) { el.innerHTML = '<p class="muted">Alt+click other checks in the list to compare their medians here.</p>'; return; }
  const data = await Promise.all(keys.map(k => series(k, st.range)));
  el.innerHTML = linesSVG(keys, data);
}
function hopsTable(r) {
  return `<table class="t hops"><tr><th>#</th><th>address</th><th>name</th><th>rtt</th></tr>` + (r.hops || []).map(h =>
    `<tr><td>${h.ttl}</td><td class="mono">${esc(h.ip || '*')}</td><td>${esc(h.name || '')}</td><td class="mono">${h.ip ? fmtMs(h.rtt) : ''}</td></tr>`).join('') + '</table>';
}
function renderRoute(info) {
  const el = $('#route'); if (!el) return;
  const peer = info.link || info.underlay || info.link_error;
  let h = '';
  if (peer) h += `<h4>NetBird tunnel</h4>${linkLine(info)}`;
  h += routeBlock(info, 't', peer ? 'Inside the tunnel every peer is one hop away.' : '');
  if (peer) {
    h += `<h4>Internet path under the tunnel</h4>`;
    const l = info.link, relayed = l?.type === 'Relayed';
    if (relayed) h += `<p class="muted">The tunnel goes through the relay <b>${esc(l.relay)}</b>: this is the path to the relay – the peer's own way to the relay can't be seen from here.</p>`;
    if (info.underlay) h += routeBlock(info.underlay, 'u', '', true);
    else h += `<span class="muted">${l?.status === 'Connected' ? 'First trace runs within a minute.' : 'Traced while a tunnel is up – none yet.'}</span>`;
  }
  el.innerHTML = h;
  el.querySelectorAll('[data-hist]').forEach(tr => tr.addEventListener('click', () => {
    const [w, i] = tr.dataset.hist.split(':'), src = w === 'u' ? info.underlay : info;
    $('#histhops-' + w).innerHTML = hopsTable((src.history || []).slice().reverse()[+i].route);
  }));
}
// how netmap's own NetBird client reaches the peer right now (from `netbird status`)
function linkLine(info) {
  const l = info.link, at = info.link_at ? ` · status ${when(info.link_at)}` : '';
  if (info.link_error) return `<p class="warnc">NetBird status not readable: ${esc(info.link_error)}</p>`;
  if (!l) return `<p class="muted">netmap's NetBird client has no connection to this peer${at}.</p>`;
  if (l.status !== 'Connected') return `<p class="muted">${esc(l.status)}${l.status === 'Idle' ? ' – no tunnel right now (lazy connection: NetBird connects on demand, or the peer is away)' : ''}${at}</p>`;
  const kind = l.type === 'Relayed' ? `<b>relayed</b> via ${esc(l.relay)}` : '<b>direct (P2P)</b>';
  const ago = l.handshake ? ` · last WireGuard handshake ${dur(Date.now() - Date.parse(l.handshake))} ago` : '';
  return `<p>${kind} · <span class="mono">${esc(l.local || '?')}</span> (${esc(l.local_type || '?')}) → <span class="mono">${esc(l.remote || '?')}</span> (${esc(l.remote_type || '?')})${l.latency_ms ? ` · NetBird latency ${fmtMs(l.latency_ms)}` : ''}${ago}<span class="muted">${at}</span></p>`;
}
function routeBlock(info, w, note, showTarget) {
  if (!info.current) return '<span class="muted">No traceroute yet (one every few minutes).</span>';
  const cur = info.current;
  let h = `<div class="muted">${showTarget ? `to <span class="mono">${esc(cur.target)}</span>: ` : ''}${cur.hops.length} hop${cur.hops.length === 1 ? '' : 's'}, ${cur.reached ? 'reaches the target' : showTarget ? 'the endpoint itself doesn\'t answer traceroutes (firewall / NAT) – the path ends at the last router that did' : 'does not reach the target'} · traced ${when(cur.time)}${cur.error ? ' · ' + esc(cur.error) : ''}${note ? ' · ' + esc(note) : ''}</div>` + hopsTable(cur);
  if (info.candidate) h += `<p class="warnc">A different route was seen once at ${when(info.candidate.time)} – waiting for confirmation.</p>`;
  const hist = (info.history || []).slice().reverse();
  const targets = new Set(hist.map(e => e.route.target)).size > 1;
  if (hist.length > 1) {
    h += `<h4>Route history</h4><table class="t"><tr><th>from</th><th>until</th>${targets ? '<th>to</th>' : ''}<th>hops</th><th>path</th></tr>` + hist.map((e, i) =>
      `<tr class="click" data-hist="${w}:${i}"><td>${when(e.from)}</td><td>${when(e.until)}</td>${targets ? `<td class="mono">${esc(e.route.target)}</td>` : ''}<td>${e.route.hops.length}</td><td class="mono">${esc(e.route.hops.filter(x => x.ip).map(x => x.name || x.ip).slice(1, 6).join(' › '))}</td></tr>`).join('') + `</table><div id="histhops-${w}"></div>`;
  }
  return h;
}

// ---------- incidents ----------
const incPast = { list: [], before: '', more: false, events: {} };
let incCurrent = [];
async function renderIncidents(more) {
  const box = $('#v-incidents');
  if (!more) ANA_SEEN.clear();
  if (st.incLog) return renderEventLog(more);
  const r = await api(`monitor/incidents?limit=100${more && incPast.before ? '&before=' + encodeURIComponent(incPast.before) : ''}`).catch(() => null);
  if (!r) { box.innerHTML = '<p class="muted">Incidents not available.</p>'; return; }
  if (!more) { incPast.list = []; incPast.events = {}; incCurrent = r.current; }
  incPast.events = { ...incPast.events, ...(r.events || {}) };
  incPast.list = incPast.list.concat(r.past);
  incPast.more = r.more;
  const last = incPast.list[incPast.list.length - 1];
  incPast.before = more || r.more ? (last ? last.end || last.start : '') : '';
  const q = (st.incQ || '').toLowerCase();
  const keep = i => (st.incOffline || i.kind !== 'offline') && (!st.incKind || i.kind === st.incKind) && (!q || i.name.toLowerCase().includes(q));
  const now = incCurrent.filter(keep), past = incPast.list.filter(keep);
  const offlineNow = incCurrent.filter(i => i.kind === 'offline').length;
  let h = `<div class="inctools"><input id="incq" placeholder="Filter by name" value="${esc(st.incQ || '')}" autocomplete="off">
    <select id="inckind"><option value="">all kinds</option>${Object.entries(INC_LABEL).map(([k, l]) => `<option value="${k}" ${k === st.incKind ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>
    <label><input type="checkbox" id="incoff" ${st.incOffline ? 'checked' : ''}> peers going offline</label>
    <span class="grow"></span><button class="btn" data-raw="1">raw event log</button></div>`;
  // an event with a member still open is "now" as a whole
  const openEv = new Set(now.map(i => i.event).filter(Boolean));
  const nowRows = incRows(now.concat(past.filter(i => openEv.has(i.event))), true, incPast.events);
  const pastRows = incRows(past.filter(i => !openEv.has(i.event)), false, incPast.events);
  h += `<h3>Now <span class="cnt">${nowRows.length}</span></h3><div class="card">${nowRows.length ? nowRows.map(x => x.html).join('') : '<span class="muted">Nothing going on right now.</span>'}${!st.incOffline && offlineNow ? `<div class="muted" style="margin-top:6px">${offlineNow} peer${offlineNow > 1 ? 's are' : ' is'} offline in NetBird (not an outage) – tick "peers going offline" to list them.</div>` : ''}</div>`;
  h += '<h3>Earlier</h3>';
  if (!pastRows.length) h += '<div class="card muted">No past incidents.</div>';
  let day = '';
  pastRows.forEach(x => {
    const label = dayLabel(new Date(x.t));
    if (label !== day) { h += (day ? '</div>' : '') + `<div class="day">${esc(label)}</div><div class="card">`; day = label; }
    h += x.html;
  });
  if (day) h += '</div>';
  if (incPast.more) h += '<button class="btn" id="incmore">load older</button>';
  box.innerHTML = h;
  if (st.incAt) focusIncident(st.incAt);
}
function focusIncident(at) {
  st.incAt = null;
  const el = [...document.querySelectorAll('#v-incidents [data-start], #v-incidents [data-gstart]')].find(x => Math.abs(Date.parse(x.dataset.start || x.dataset.gstart) - at) < 1500);
  if (!el) return;
  for (let d = el.tagName === 'SUMMARY' ? el.parentElement : el.closest('details'); d; d = d.parentElement.closest('details')) d.open = true;
  el.classList.add('flash');
  el.scrollIntoView({ block: 'center' });
}
// incidents of the same kind that started (and ended) within 3 minutes of each other are one event
// seen by several checks – a site going away, a slow uplink – and are shown as one foldable row
function clusters(list) {
  const out = [], near = (a, b) => Math.abs(Date.parse(a) - Date.parse(b)) <= 180e3;
  list.forEach(i => {
    const c = out[out.length - 1], f = c && c[0];
    if (f && f.kind === i.kind && i.kind !== 'route' && near(f.start, i.start) && (!f.end && !i.end || f.end && i.end && near(f.end, i.end))) c.push(i);
    else out.push([i]);
  });
  return out;
}
function clusterRow(c, now) {
  if (c.length === 1) return now ? incRowNow(c[0]) : incRowPast(c[0]);
  const ana = anaBlock(c.find(i => i.analysis?.status === 'done') || c.find(i => i.analysis) || c[0]);
  const f = c[0], names = c.map(i => i.name), shown = names.slice(0, 5).join(', ') + (names.length > 5 ? ` +${names.length - 5} more` : '');
  const t0 = Math.min(...c.map(i => Date.parse(i.start))), t1 = Math.max(...c.map(i => i.end ? Date.parse(i.end) : 0));
  const right = now ? `<b>for ${dur(Date.now() - t0)}</b><div class="muted">since ${when(new Date(t0))}</div>`
    : t1 ? `<b>${dur(t1 - t0)}</b><div class="muted">${when(new Date(t0))} – ${new Date(t1).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</div>` : `<b>ended</b><div class="muted">from ${when(new Date(t0))}</div>`;
  return `<details class="incg"><summary class="inc ${now ? '' : 'past'}"><span class="ic">${INC_ICON[f.kind] || ''}</span>
    <div class="ib"><div class="it"><b>${c.length} checks</b> <span class="badge ${now && f.kind === 'down' ? 'down' : now ? 'warn' : ''}">${esc(INC_LABEL[f.kind] || f.kind)}${now ? '' : ' · resolved'}</span><span class="muted fold1">▸ show</span>${anomalous(f) ? expectBtn(c) : ''}</div><div class="im">${esc(shown)}</div></div>
    <div class="iw">${right}</div></summary><div class="incg-body">${c.map(now ? incRowNow : incRowPast).join('')}</div></details>${outAna(ana)}`;
}
async function renderPatterns() {
  const el = $('#patlist'); if (!el) return;
  const ps = await api('monitor/patterns').catch(() => null);
  if (!ps) { el.innerHTML = '<span class="muted">not available</span>'; return; }
  if (!ps.length) { el.innerHTML = '<span class="muted">None yet. Mark an unusual-latency/jitter incident with "this is expected…", or netmap learns one after seeing it on 3 days.</span>'; return; }
  el.innerHTML = ps.map(p => {
    const hh = n => String(Math.floor(n / 60)).padStart(2, '0') + ':' + String(n % 60).padStart(2, '0');
    const l = p.last, last = !l ? '' : l.missing ? `last: ${esc(l.day)} – missing` : `last: ${esc(l.day)}${l.note ? ' – ' + esc(l.note) : ' – normal'}`;
    return `<div class="pat"><div><b>${esc(p.name)}</b> <span class="badge">${p.source === 'user' ? 'marked by you' : 'learned'}</span></div>
      <div class="muted">${p.weekday < 0 ? 'daily' : ['Sundays', 'Mondays', 'Tuesdays', 'Wednesdays', 'Thursdays', 'Fridays', 'Saturdays'][p.weekday]} from ${hh(p.start)}, usually ~${p.expected_min} min · ${p.signal === 'shift' ? 'latency level' : 'jitter'} · ${p.members.length} check${p.members.length > 1 ? 's' : ''}: ${esc(p.members.map(m => m.name || m.check).join(', '))}${last ? ' · ' + last : ''}</div>
      <button class="btn" data-delpat="${esc(p.id)}">forget</button></div>`;
  }).join('');
}
function dayLabel(d) {
  const t = new Date(); t.setHours(0, 0, 0, 0);
  const x = new Date(d); x.setHours(0, 0, 0, 0);
  const diff = Math.round((t - x) / 864e5);
  return diff === 0 ? 'Today' : diff === 1 ? 'Yesterday' : x.toLocaleDateString([], { weekday: 'long', day: '2-digit', month: 'short' });
}
let evBefore = 0, evList = [];
async function renderEventLog(more) {
  if (!more) { evBefore = 0; evList = []; }
  const page = await api(`monitor/events?limit=200${evBefore ? '&before=' + evBefore : ''}`).catch(() => []);
  evList = evList.concat(page);
  if (page.length) evBefore = page[page.length - 1].id;
  const kinds = [...new Set(evList.map(e => e.kind))];
  const shown = evList.filter(e => (!st.evKind || e.kind === st.evKind) && (!st.evProblem || e.problem));
  $('#v-incidents').innerHTML = `<div class="inctools"><button class="btn" data-raw="0">← incidents</button><label>kind <select id="evkind"><option value="">all</option>${kinds.map(k => `<option value="${k}" ${k === st.evKind ? 'selected' : ''}>${esc(KIND_LABEL[k] || k)}</option>`).join('')}</select></label>
    <label><input type="checkbox" id="evprob" ${st.evProblem ? 'checked' : ''}> problems only</label><span class="muted">${shown.length} of ${evList.length} loaded · every single event, newest first</span></div>
    <div class="card">${shown.map(evRow).join('') || '<span class="muted">No events.</span>'}</div>${page.length === 200 ? '<button class="btn" id="evmore">load older</button>' : ''}`;
}

// ---------- settings ----------
async function renderSettings() {
  SET = await api('monitor/settings').catch(() => null);
  if (!SET) { $('#v-settings').innerHTML = '<p class="muted">Settings not available.</p>'; return; }
  const n = OV?.notify || {};
  const num = (k, label, help, step = 1) => `<label for="s-${k}">${label}</label><input id="s-${k}" type="number" step="${step}" value="${SET[k]}"><span class="h">${help}</span>`;
  $('#v-settings').innerHTML = `<h3>Alert rules</h3><div class="card"><div class="sform">
    ${num('down_after', 'Down after', 'failed checks in a row (one check per minute)')}
    ${num('up_after', 'Up again after', 'good checks in a row')}
    ${num('latency_factor', 'Latency alert at', '× the normal latency (median of the last 24 h, needs 3 h of history) …', 0.1)}
    ${num('latency_min_ms', '… and at least', 'ms above normal (ignores tiny absolute jumps)')}
    ${num('latency_min_ms_http', '… for HTTPS checks', 'ms above normal (web requests vary much more than pings)')}
    ${num('latency_minutes', '… for', 'measurements in a row')}
    ${num('loss_percent', 'Packet loss alert at', '% average over the last 5 measurements')}
    ${num('trace_interval', 'Traceroute every', `seconds per ping target (60–3600; more often = route changes noticed sooner)`)}
    ${num('route_confirm', 'Route change after', `traceroutes in a row showing the new route (= after ${Math.round(SET.trace_interval * SET.route_confirm / 60)}–${Math.round(SET.trace_interval * (SET.route_confirm + 1) / 60)} min)`)}
    ${num('cert_days', 'Certificate warning', 'days before expiry')}
    ${num('group_min', 'Many checks at once', 'checks unusual in the same 5-minute window open one incident right away, even for a short event (2–100; off with anomaly detection off)')}
    <label>Normal level</label><button class="btn" data-relearn="1" title="after a change of path or line (other DNS, new uplink): forget what was normal before">restart from now</button><span class="h">${SET.baseline_since ? `learned from data since ${esc(when(SET.baseline_since))}` : 'learned from the last 24 h and the same time on earlier days'}${DNSINFO ? ` · checks resolve names via ${esc(DNSINFO)}` : ''}</span>
    <label for="s-anom">Anomaly detection</label><select id="s-anom">${['off', 'low', 'normal', 'high'].map(v => `<option ${SET.anomaly_sensitivity === v ? 'selected' : ''}>${v}</option>`).join('')}</select><span class="h">how far from its own normal (last 24 h and the same time on earlier days) a check's latency level or jitter must move before it is "unusual"</span>
    </div></div>
    <h3>Known patterns</h3><div class="card" id="patlist"><span class="muted">loading…</span></div>
    <h3>Send to Telegram</h3><div class="card"><div class="toggles2">${Object.keys(KIND_LABEL).map(k => `<label><input type="checkbox" data-notify="${k}" ${SET.notify[k] ? 'checked' : ''}> ${KIND_ICON[k]} ${esc(KIND_LABEL[k])}</label>`).join('')}</div>
    <p class="muted">${n.via ? `Sending via ${esc(n.via)}.` : 'No Telegram bot configured (NETMAP_TELEGRAM_TOKEN + NETMAP_TELEGRAM_CHAT).'} ${n.last_ok ? 'Last message ' + ago(n.last_ok) + ' ago.' : ''} ${n.last_error ? '<span class="bad">Last error: ' + esc(n.last_error) + '</span>' : ''} ${n.pending ? n.pending + ' waiting.' : ''}</p>
    <button class="btn" id="s-test" ${n.via ? '' : 'disabled'}>Send a test message</button> <span id="s-testmsg" class="muted"></span></div>
    <button class="btn primary" id="s-save">Save rules</button> <span id="s-msg" class="muted"></span>
    <h3>What the states mean</h3><div class="card states-help">
      <div><span class="dot up"></span><b>up</b> – the last check answered (one lost echo in a burst is normal noise, it only shows in the chart).</div>
      <div><span class="dot degraded"></span><b>degraded</b> – still reachable, but something is off: the last check got no answer at all (not often enough yet for "down"), latency is far above its normal level, packet loss is high over the last 5 checks, or the certificate expires soon.</div>
      <div><span class="dot down"></span><b>down</b> – no answer ${SET.down_after} checks in a row (about ${SET.down_after} minutes; ping: all echoes lost, TCP: no connection, HTTPS: no response or HTTP 5xx). Up again after ${SET.up_after} good checks. Down is what opens an incident and sends a Telegram message.</div>
      <div><span class="dot offline"></span><b>offline</b> – only for NetBird peers: NetBird itself says the peer isn't connected (laptop closed, client stopped). That's not treated as an outage – no down alert, no Telegram by default; a down that was open is closed as "cleared".</div>
      <div>🟡 <b>unusual latency / unusual jitter</b> – the latency level or the spread of the echoes (the smoke) is far outside what is normal for this check, compared with its last 24 h <i>and</i> with the same time on earlier days, for 15 minutes. Something that happens every day at the same time is normal at that time.</div>
      <div>🟣 <b>many checks at once</b> – ${SET.group_min || 'several'} or more checks unusual in the same 5-minute window: one incident at once, even for a short event, naming the sites and the route hop they share (a full uplink, a failing line). Their own notifications are held back while it is open.</div>
      <div>🔁 <b>patterns</b> – known recurring deviations (a nightly backup): marked with "this is expected…" on an incident, or learned after 3 days. They don't alert any more; a missing occurrence, a much longer or shorter one, or a late start is an incident instead.</div>
      <div><span class="dot unknown"></span><b>unknown</b> – no result for 3 intervals (just started, or the target needs a probe nobody runs).</div></div>
    <h3>Own rules and mutes <span class="cnt">folders and checks – change them there</span></h3><div class="card">${ownRulesList()}</div>`;
  renderPatterns();
}

// ---------- events wiring ----------
document.addEventListener('click', async e => {
  // a click on an incident's shading in a chart: select it in all charts and jump to it in the list below
  const chart = e.target.closest('#ch-lat svg, #ch-loss svg, #ch-jit svg');
  if (chart && pickChartIncident(chart, e.clientX)) return;
  const ab = e.target.closest('[data-analyse]');
  if (ab) {
    e.preventDefault(); e.stopPropagation();
    ab.disabled = true; ab.textContent = 'queued…';
    try { await send('POST', 'monitor/analyse', { incident: ab.dataset.analyse }); setTimeout(() => { if (st.tab === 'incidents') renderIncidents(); }, 1500); }
    catch (err) { ab.textContent = 'failed: ' + err.message; }
    return;
  }
  if (e.target.closest('.ana')) { if (!e.target.closest('a')) e.stopPropagation(); return; } // reading an analysis doesn't open the chart
  const xd = e.target.closest('[data-expect-do]');
  if (xd) {
    e.preventDefault(); e.stopPropagation();
    const list = INCREG[+xd.dataset.ref] || [], box = xd.closest('.xchoose');
    box.innerHTML = '<span class="muted">saving…</span>';
    try {
      const r = await send('POST', 'monitor/patterns', { incidents: list.map(i => ({ check: i.check, by: i.by, kind: i.kind, start: i.start, end: i.end || undefined })), repeat: xd.dataset.expectDo });
      const ps = Array.isArray(r) ? r : [r];
      box.innerHTML = `<span class="ok">✓ saved as pattern${ps.length > 1 ? 's' : ''} ${ps.map(p => `"${esc(p.name)}"`).join(' and ')} – ${ps.length > 1 ? 'they' : 'it'} won't alert any more; a missing or changed occurrence will.</span>`;
      setTimeout(() => { load(); if (st.tab === 'incidents') renderIncidents(); }, 2500);
    } catch (err) { box.innerHTML = `<span class="bad">${esc(err.message)}</span>`; }
    return;
  }
  if (e.target.closest('[data-expect-cancel]')) { e.preventDefault(); e.stopPropagation(); e.target.closest('.xchoose').remove(); return; }
  const xp = e.target.closest('[data-expect]');
  if (xp) {
    e.preventDefault(); e.stopPropagation();
    const row = xp.closest('.inc'), open = row.nextElementSibling?.classList.contains('xchoose');
    document.querySelectorAll('.xchoose').forEach(x => x.remove());
    if (open) return;
    const list = INCREG[+xp.dataset.expect] || [], t = new Date(list[0].start);
    const hm = t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }), wd = t.toLocaleDateString('en', { weekday: 'long' });
    const div = document.createElement('div');
    div.className = 'xchoose';
    const kinds = new Set(list.map(i => i.kind));
    div.innerHTML = `<span>${list.length > 1 ? `These ${list.length} checks` : 'This'} normally ${kinds.size > 1 ? 'look like this' : list[0].kind === 'shift' ? 'have a different latency level' : 'get more jitter'} at this time:</span>
      <button class="btn primary" data-expect-do="daily" data-ref="${xp.dataset.expect}">every day around ${hm}</button>
      <button class="btn" data-expect-do="weekly" data-ref="${xp.dataset.expect}">every ${wd} around ${hm}</button>
      <button class="btn" data-expect-cancel="1">cancel</button>`;
    (row.tagName === 'SUMMARY' ? row.parentElement : row).after(div);
    return;
  }
  const dp = e.target.closest('[data-delpat]');
  if (dp) { if (confirm('Forget this pattern? Its deviations will alert again until it is marked or learned again.')) { await send('DELETE', 'monitor/patterns/' + encodeURIComponent(dp.dataset.delpat)).catch(() => null); renderPatterns(); } return; }
  const k = e.target.closest('[data-k]');
  if (k && !e.target.closest('input')) {
    if (st.tab === 'checks' && e.altKey) { st.compare.has(k.dataset.k) ? st.compare.delete(k.dataset.k) : st.compare.add(k.dataset.k); renderChecks(); renderCompare(); return; }
    if (st.tab === 'checks' && k.classList.contains('crow') && k.dataset.k === st.sel) { deselect(); return; }
    if (k.dataset.start) {
      // from an incident: smallest range that fits it, its span shaded in the charts
      st.range = rangeFor(k.dataset.start);
      st.mark = { t0: Date.parse(k.dataset.start), t1: k.dataset.end ? Date.parse(k.dataset.end) : Date.now(), open: !k.dataset.end };
    } else if (k.dataset.k !== st.sel) st.mark = null;
    openCheck(k.dataset.k); return;
  }
  const rb = e.target.closest('[data-runner]');
  if (rb) {
    setRunner(rb.dataset.runner);
    const cur = st.sel && findCheck(st.sel);
    const twin = cur && (OV.checks || []).find(x => x.id === cur.id && inView(x));
    if (twin && keyOf(twin) !== st.sel) { openCheck(keyOf(twin)); return; }
    render(); return;
  }
  const gs = e.target.closest('[data-gsel]');
  if (gs) { st.folder === gs.dataset.gsel ? deselect() : openFolder(gs.dataset.gsel); return; } // the summary selects the folder
  const gh = e.target.closest('[data-g]');
  if (gh) { st.open[gh.dataset.g] = !gh.classList.contains('open'); saveOpen(); renderChecks(); return; }
  if (e.target.closest('[data-fold]')) { const v = e.target.closest('[data-fold]').dataset.fold === 'open'; document.querySelectorAll('#crows [data-g]').forEach(g => st.open[g.dataset.g] = v); if (v) (OV.checks || []).forEach(c => { const [a, b] = c.group || ['Other']; st.open[a] = true; if (b) st.open[a + '›' + b] = true; }); saveOpen(); renderChecks(); return; }
  if (e.target.closest('.tile[data-goto]')) { location.hash = e.target.closest('.tile[data-goto]').dataset.goto; return; }
  const tile = e.target.closest('.tile[data-state]');
  if (tile) { location.hash = 'checks?state=' + tile.dataset.state; return; }
  const sb = e.target.closest('#cstates [data-s]');
  if (sb) { const s = sb.dataset.s; st.states.has(s) ? st.states.delete(s) : st.states.add(s); syncHash(); renderChecks(); return; }
  if (e.target.closest('[data-clear-filters]')) { st.states.clear(); st.q = ''; st.group = ''; $('#cq').value = ''; $('#cgroup').value = ''; syncHash(); renderChecks(); return; }
  if (e.target.closest('[data-clear-compare]')) { st.compare.clear(); renderChecks(); renderCompare(); return; }
  if (e.target.closest('[data-deselect]')) { deselect(); return; }
  if (e.target.closest('[data-relearn]')) {
    if (!confirm('Restart the normal level from now? Latency and jitter will be compared only with data from now on; anomaly alerts resume after about 30 minutes, the time-of-day comparison after 3 days.')) return;
    SET.baseline_since = new Date().toISOString();
    try { SET = await send('PUT', 'monitor/settings', SET); renderSettings(); } catch (err) { alert(err.message); }
    return;
  }
  if (e.target.closest('[data-unmark]')) { st.mark = null; $('#cdetail').dataset.shown = ''; renderDetail(); return; }
  const rg = e.target.closest('[data-range]');
  if (rg) { st.range = rg.dataset.range; renderDetail(); return; }
  const mu = e.target.closest('[data-mute]');
  if (mu) {
    const c = !st.folder && findCheck(st.sel); if (!st.folder && !c) return;
    SET = await send('POST', 'monitor/mute', st.folder ? { folder: st.folder, minutes: +mu.dataset.mute } : { check: c.id, minutes: +mu.dataset.mute });
    renderRules(); await load(); return;
  }
  const rsc = e.target.closest('[data-rscope]');
  if (rsc) { st.rscope = rsc.dataset.rscope; renderRules(); return; }
  if (e.target.id === 'cs-save') { saveRules(); return; }
  if (e.target.id === 's-save') {
    ['down_after', 'up_after', 'latency_factor', 'latency_min_ms', 'latency_min_ms_http', 'latency_minutes', 'loss_percent', 'route_confirm', 'trace_interval', 'group_min', 'cert_days'].forEach(k => SET[k] = parseFloat($('#s-' + k).value));
    document.querySelectorAll('[data-notify]').forEach(cb => SET.notify[cb.dataset.notify] = cb.checked);
    SET.anomaly_sensitivity = $('#s-anom').value;
    try { SET = await send('PUT', 'monitor/settings', SET); $('#s-msg').textContent = 'saved'; renderSettings(); } catch (err) { $('#s-msg').textContent = err.message; }
    return;
  }
  if (e.target.id === 's-test') { $('#s-testmsg').textContent = 'sending…'; const r = await send('POST', 'monitor/test', {}).catch(err => ({ error: err.message })); $('#s-testmsg').textContent = r.ok ? 'sent – check Telegram' : r.error; return; }
  if (e.target.id === 'evmore') renderEventLog(true);
  if (e.target.id === 'incmore') renderIncidents(true);
  const raw = e.target.closest('[data-raw]');
  if (raw) { st.incLog = raw.dataset.raw === '1'; renderIncidents(); return; }
});
document.addEventListener('change', e => {
  if (e.target.id === 'cgroup') { st.group = e.target.value; renderChecks(); }
  if (e.target.id === 'csort') { st.sort = e.target.value; renderChecks(); }
  if (e.target.id === 'evkind') { st.evKind = e.target.value; renderEventLog(); }
  if (e.target.id === 'evprob') { st.evProblem = e.target.checked; renderEventLog(); }
  if (e.target.id === 'inckind') { st.incKind = e.target.value; renderIncidents(); }
  if (e.target.id === 'incoff') { st.incOffline = e.target.checked; renderIncidents(); }
});
$('#cq').addEventListener('input', e => { st.q = e.target.value; renderChecks(); });
let incTimer = 0;
document.addEventListener('input', e => {
  if (e.target.id !== 'incq') return;
  st.incQ = e.target.value; clearTimeout(incTimer);
  incTimer = setTimeout(() => { renderIncidents(); setTimeout(() => { const el = $('#incq'); if (el) { el.focus(); el.setSelectionRange(el.value.length, el.value.length); } }); }, 250);
});

api('monitor/settings').then(s => SET = s).catch(() => { });
try { const t = localStorage.getItem('netmap.title'); if (t) { $('#title').textContent = t; document.title = t + ' · monitoring'; } } catch (e) { }
$('#syncBtn').addEventListener('click', async () => {
  const b = $('#syncBtn'); b.disabled = true; b.textContent = 'Syncing…';
  try { await fetch('api/sync', { method: 'POST', headers: { 'X-Netmap': '1' } }); await load(); }
  finally { b.disabled = false; b.textContent = 'Sync'; }
});
new ResizeObserver(() => document.body.style.setProperty('--hdr', $('header.top').offsetHeight + 'px')).observe($('header.top'));
route();
load();
setInterval(load, 30000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) load(); });
})();

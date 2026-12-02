// netmap monitoring view – no build step.
(() => {
'use strict';
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const api = (p, o = {}) => fetch('api/' + p, { cache: 'no-store', ...o }).then(r => r.ok ? r.json() : Promise.reject(new Error('HTTP ' + r.status)));
const send = (method, p, body) => api(p, { method, headers: { 'X-Netmap': '1', 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
const fmtMs = v => v == null || v < 0 ? '–' : v >= 100 ? Math.round(v) + ' ms' : v.toFixed(1) + ' ms';
const pct = v => v == null || v < 0 ? '–' : (v * 100).toFixed(v >= 0.9995 ? 2 : 2) + '%';
const when = t => { const d = new Date(t); return isNaN(d) ? '' : d.toLocaleString([], { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' }); };
const ago = t => { if (!t) return ''; const s = (Date.now() - new Date(t)) / 1000; return s < 90 ? Math.round(s) + ' s' : s < 5400 ? Math.round(s / 60) + ' min' : s < 129600 ? (s / 3600).toFixed(1) + ' h' : (s / 86400).toFixed(1) + ' days'; };
const KIND_LABEL = { down: 'down', up: 'up', latency: 'latency high', latency_ok: 'latency ok', loss: 'packet loss', loss_ok: 'loss ok', route: 'route changed', cert: 'certificate', cert_ok: 'certificate renewed', cleared: 'cleared', offline: 'offline', online: 'online' };
const KIND_ICON = { down: '🔴', up: '🟢', latency: '🟠', latency_ok: '🟢', loss: '🟠', loss_ok: '🟢', route: '🛣', cert: '🔐', cert_ok: '🟢', cleared: '⚪', offline: '⚪', online: '🟢' };
const INC_LABEL = { down: 'down', latency: 'high latency', loss: 'packet loss', cert: 'certificate expiring', route: 'route changed', offline: 'offline in NetBird' };
const INC_ICON = { down: '🔴', latency: '🟠', loss: '🟠', cert: '🔐', route: '🛣', offline: '⚪' };
const dur = ms => { const s = Math.max(0, ms / 1000); if (s < 60) return Math.round(s) + ' s'; if (s < 3600) return Math.round(s / 60) + ' min'; if (s < 172800) { const h = Math.floor(s / 3600), m = Math.round(s % 3600 / 60); return h + ' h' + (m ? ' ' + m + ' min' : ''); } const d = Math.floor(s / 86400), h = Math.round(s % 86400 / 3600); return d + ' d' + (h ? ' ' + h + ' h' : ''); };
const incKey = i => i.check + '|' + (i.by === 'netbird' ? 'server' : i.by);
const RANGES = ['3h', '1d', '7d', '30d', '180d', '1y', '5y'];
const RANGE_H = { '3h': 3, '1d': 24, '7d': 168, '30d': 720, '180d': 4320, '1y': 8760, '5y': 43800 };
const RANK = { down: 4, degraded: 3, up: 2, offline: 1, unknown: 0 };
const PALETTE = ['#378ADD', '#D85A30', '#639922', '#7F77DD', '#BA7517', '#D4537E', '#0F6E56', '#993C1D'];

let OV = null, SET = null;
function loadOpen() { try { return JSON.parse(localStorage.getItem('netmap.monitor.open') || '{}') || {}; } catch (e) { return {}; } }
function saveOpen() { try { localStorage.setItem('netmap.monitor.open', JSON.stringify(st.open)); } catch (e) { } }
const st = { open: loadOpen(), tab: 'overview', sel: null, range: '1d', compare: new Set(), q: '', group: '', sort: 'state', states: new Set(), evKind: '', evProblem: false };
const keyOf = c => c.id + '|' + c.by;
const groupOf = id => id.split(':')[0];
const findCheck = k => (OV?.checks || []).find(c => keyOf(c) === k);

// ---------- routing ----------
function route() {
  const [h, query = ''] = location.hash.slice(1).split('?');
  const [tab, ...rest] = h.split('/');
  st.tab = tab === 'events' ? 'incidents' : ['overview', 'checks', 'incidents', 'settings'].includes(tab) ? tab : 'overview';
  if (st.tab === 'checks') {
    st.sel = rest.length ? decodeURIComponent(rest.join('/')) : null;
    // the state filter lives in the URL: #checks?state=degraded (plain #checks = no filter)
    const sf = new URLSearchParams(query).get('state');
    st.states = new Set(sf ? sf.split(',').filter(x => RANK[x] != null) : []);
  }
  document.querySelectorAll('#mtabs a').forEach(a => a.classList.toggle('on', a.dataset.t === st.tab));
  document.querySelectorAll('.view').forEach(v => v.classList.toggle('on', v.id === 'v-' + st.tab));
  render();
}
window.addEventListener('hashchange', route);
const stateQuery = () => st.states.size ? '?state=' + [...st.states].join(',') : '';
function openCheck(k) {
  const h = '#checks/' + encodeURIComponent(k) + stateQuery();
  if (location.hash === h) { st.sel = k; render(); } else location.hash = h;
}
function deselect() { st.sel = null; st.mark = null; location.hash = 'checks' + stateQuery(); }
// the smallest range that shows the incident with a little time before it
function rangeFor(start) {
  const lead = Date.now() - Date.parse(start);
  // fits = its start lies inside the window, with 2 % of the window (at least 5 min) before it
  return RANGES.find(r => lead + Math.max(5 * 60e3, RANGE_H[r] * 36e5 * 0.02) <= RANGE_H[r] * 36e5) || RANGES[RANGES.length - 1];
}
function syncHash() { // keep the URL in step with the filter without re-routing
  const base = 'checks' + (st.sel ? '/' + encodeURIComponent(st.sel) : '');
  history.replaceState(null, '', '#' + base + stateQuery());
}

// ---------- loading ----------
async function load() {
  try {
    OV = await api('monitor/overview');
    $('#mstatus').textContent = `${OV.checks.length} checks · updated ${new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
    $('#mstatus').classList.remove('bad');
  } catch (e) { $('#mstatus').textContent = 'monitoring unavailable: ' + e.message; $('#mstatus').classList.add('bad'); return; }
  render(true);
}
function render(refresh) {
  if (!OV) return;
  if (st.tab === 'overview') renderOverview();
  if (st.tab === 'checks') { renderChecks(); if (!refresh || st.sel || !$('#cdetail').innerHTML.trim()) renderDetail(refresh); }
  if (st.tab === 'incidents' && (!refresh || (!st.incLog && !incPast.before))) renderIncidents();
  if (st.tab === 'settings' && !refresh) renderSettings();
}

// ---------- overview ----------
function renderOverview() {
  const c = OV.counts || {}, problems = OV.checks.filter(x => x.state !== 'offline' && ((x.alerts || []).length || x.state === 'down'));
  const n = OV.notify || {};
  let h = '<div class="tiles">' + ['down', 'degraded', 'up', 'offline', 'unknown'].map(s =>
    `<div class="tile ${s}" data-state="${s}"><div class="v">${c[s] || 0}</div><div class="l">${s}</div></div>`).join('') +
    `<div class="tile"><div class="v">${problems.length}</div><div class="l">open problems</div></div>` +
    `<div class="tile"><div class="v ${n.last_error ? 'bad' : n.via ? 'ok' : 'muted'}" style="font-size:15px;padding:6px 0">${n.via ? esc(n.via) : 'no alerts'}</div><div class="l">${n.last_error ? 'last send failed' : n.last_ok ? 'last sent ' + ago(n.last_ok) + ' ago' : n.via ? 'nothing sent yet' : 'set NETMAP_TELEGRAM_*'}</div></div></div>`;
  h += '<h3>Open problems</h3>';
  h += problems.length ? `<div class="card"><table class="t"><tr><th>check</th><th>state</th><th>alerts</th><th>since</th><th>now</th></tr>` + problems.map(x =>
    `<tr class="click" data-k="${esc(keyOf(x))}"><td><span class="dot ${x.state}"></span> ${esc(x.name)} <span class="muted">· ${esc(x.by)}</span></td><td>${esc(x.state)}</td><td>${(x.alerts || []).map(a => `<span class="badge warn">${esc(KIND_LABEL[a] || a)}</span>`).join(' ')}<div class="muted" style="font-size:12px">${esc(x.reason || '')}</div></td><td>${x.since ? ago(x.since) : ''}</td><td class="mono">${x.last?.received ? fmtMs(x.last.med) : esc((x.last?.error || '').slice(0, 50))}</td></tr>`).join('') + '</table></div>'
    : '<div class="card muted">Nothing wrong right now.</div>';
  const resolved = clusters((OV.incidents?.past || []).filter(i => i.kind !== 'offline')).slice(0, 6);
  h += '<h3>Recently resolved <a class="more" href="#incidents">all incidents →</a></h3><div class="card">' + (resolved.length ? resolved.map(c => clusterRow(c, false)).join('') : '<span class="muted">Nothing resolved yet.</span>') + '</div>';
  const slow = OV.checks.filter(x => x.last?.received && x.kind === 'ping').sort((a, b) => b.last.med - a.last.med).slice(0, 8);
  h += '<h3>Highest latency now</h3><div class="card"><table class="t">' + slow.map(x =>
    `<tr class="click" data-k="${esc(keyOf(x))}"><td>${esc(x.name)}</td><td class="mono">${fmtMs(x.last.med)}</td><td>${x.baseline ? '<span class="muted">normal ' + fmtMs(x.baseline) + '</span>' : ''}</td><td>${sparkSVG(x.spark, 120, 22)}</td></tr>`).join('') + '</table></div>';
  $('#v-overview').innerHTML = h;
}
function incRowNow(i) {
  return `<div class="inc" data-k="${esc(incKey(i))}" data-start="${esc(i.start)}"><span class="ic">${INC_ICON[i.kind] || ''}</span>
    <div class="ib"><div class="it"><b>${esc(i.name)}</b> <span class="badge ${i.kind === 'down' ? 'down' : 'warn'}">${esc(INC_LABEL[i.kind] || i.kind)}</span>${i.by !== 'server' && i.by !== 'netbird' ? ` <span class="muted">from ${esc(i.by)}</span>` : ''}</div><div class="im">${esc(i.start_msg)}</div></div>
    <div class="iw"><b>for ${dur(Date.now() - Date.parse(i.start))}</b><div class="muted">since ${when(i.start)}</div></div></div>`;
}
function incRowPast(i) {
  const t0 = Date.parse(i.start), t1 = i.end ? Date.parse(i.end) : 0;
  let right;
  if (i.kind === 'route') right = `<div class="muted">${when(i.start)}</div>`;
  else if (!t1) right = `<b>ended</b><div class="muted">from ${when(i.start)} · end not recorded</div>`;
  else right = `<b>${dur(t1 - t0)}</b><div class="muted">${when(i.start)} – ${new Date(t1).toDateString() === new Date(t0).toDateString() ? new Date(t1).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : when(i.end)}</div>`;
  const what = i.kind === 'route' ? i.start_msg : i.cleared && i.end_msg ? i.end_msg : i.start_msg;
  return `<div class="inc past" data-k="${esc(incKey(i))}" data-start="${esc(i.start)}" data-end="${esc(i.end || i.start)}"><span class="ic">${INC_ICON[i.kind] || ''}</span>
    <div class="ib"><div class="it"><b>${esc(i.name)}</b> <span class="badge">${i.kind === 'route' ? 'route changed' : esc(INC_LABEL[i.kind] || i.kind) + (i.kind === 'offline' ? '' : i.cleared ? ' · cleared' : ' · resolved')}</span></div><div class="im">${esc(what)}</div></div>
    <div class="iw">${right}</div></div>`;
}
function evRow(e) {
  return `<div class="ev ${e.problem ? '' : 'ok'}" data-k="${esc(e.check + '|' + (e.by === 'netbird' ? 'server' : e.by))}"><span class="t">${when(e.time)}</span><span>${KIND_ICON[e.kind] || ''}</span><span class="m">${esc(e.message)}${e.notified ? ' <span class="muted">· sent</span>' : ''}</span></div>`;
}

// ---------- checks list ----------
function renderChecks() {
  const counts = {};
  OV.checks.forEach(c => counts[c.state] = (counts[c.state] || 0) + 1);
  const filtered = st.states.size || st.q || st.group;
  $('#cstates').innerHTML = ['down', 'degraded', 'up', 'offline', 'unknown'].filter(s => counts[s] || st.states.has(s)).map(s =>
    `<button data-s="${s}" class="${st.states.has(s) ? 'on' : ''}"><span class="dot ${s}"></span> ${s} ${counts[s] || 0}</button>`).join('') +
    (filtered ? `<button data-clear-filters="1" class="clearf">× clear filters</button>` : '') +
    (st.compare.size ? `<button data-clear-compare="1">clear compare (${st.compare.size})</button>` : '') +
    `<span class="fold"><button data-fold="open" title="open all folders">expand</button><button data-fold="close" title="close all folders">collapse</button></span>`;
  const q = st.q.toLowerCase();
  let rows = OV.checks.filter(c => (!q || (c.name + ' ' + c.target).toLowerCase().includes(q)) && (!st.group || groupOf(c.id) === st.group) && (!st.states.size || st.states.has(c.state)));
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
    const sub = [c.kind + (c.port ? ' :' + c.port : ''), c.by, c.last?.received ? fmtMs(c.last.med) : (c.last?.error || '').slice(0, 30), c.last?.loss > 0 && c.last.loss < 1 ? Math.round(c.last.loss * 100) + '% loss' : '', c.avail?.['1d'] >= 0 ? pct(c.avail['1d']) + ' 24h' : ''].filter(Boolean).join(' · ');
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
    h += `<div class="ghead l1 ${o1 ? 'open' : ''}" data-g="${esc(k1)}"><span class="caret">▸</span><span class="gn">${esc(g1)}</span><span class="gc">${summary(all)}</span></div>`;
    if (!o1) return;
    // single checks and sub-folders are sorted together (a sub-folder ranks like its first check)
    const subs = [...sub], flatten = subs.length === 1 && subs[0][1].length < 4;
    const entries = [];
    subs.forEach(([g2, list]) => { if (!g2 || flatten) list.forEach(c => entries.push({ c, name: c.name })); else entries.push({ g2, list, c: list[0], name: g2 }); });
    entries.sort((a, b) => (st.sort === 'name' ? 0 : sorts[st.sort](a.c, b.c)) || a.name.localeCompare(b.name));
    entries.forEach(e => {
      if (!e.g2) { h += crow(e.c); return; }
      const k2 = g1 + '›' + e.g2, o2 = isOpen(k2, e.list);
      h += `<div class="ghead l2 ${o2 ? 'open' : ''}" data-g="${esc(k2)}"><span class="caret">▸</span><span class="gn">${esc(e.g2)}</span><span class="gc">${summary(e.list)}</span></div>`;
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
  if (!c) return renderGallery(box);
  if (refresh && box.dataset.shown === st.sel && box.dataset.shownRange === st.range) { updateDetailHead(c); return; }
  box.dataset.shown = st.sel; box.dataset.shownRange = st.range;
  const cs = SET?.checks?.[c.id] || {};
  let h = `<div id="dhead"></div>`;
  h += `<div class="ranges">${RANGES.map(r => `<button data-range="${r}" class="${r === st.range ? 'on' : ''}">${r}</button>`).join('')}</div>`;
  h += `<h3>Latency</h3><div class="chart" id="ch-lat"><div class="muted" style="padding:10px">loading…</div></div>`;
  h += `<div id="ch-stats"></div><div class="legend2"><span><i class="gsmoke" style="opacity:.45;height:9px"></i>spread of all pings</span><span>median by loss:</span>${LOSS_STEPS.map(([, c, l]) => `<span><i style="background:${c}"></i>${l}</span>`).join('')}<span><i class="gdown" style="height:9px"></i>no answer</span><span id="ch-inclegend"></span></div>`;
  h += `<h3>Packet loss</h3><div class="chart" id="ch-loss"></div>`;
  h += `<h3>Compare</h3><div id="cmp"></div>`;
  if (c.kind === 'ping') h += `<h3>Route</h3><div id="route" class="card"><span class="muted">loading…</span></div>`;
  h += `<h3>Incidents</h3><div id="devents" class="card"><span class="muted">loading…</span></div>`;
  h += `<h3>Settings for this check</h3><div class="card"><div class="toggles2">
    <span>Mute notifications:</span>${[[60, '1 h'], [480, '8 h'], [1440, '1 day'], [10080, '7 days'], [0, 'unmute']].map(([m, l]) => `<button class="btn" data-mute="${m}">${l}</button>`).join('')}</div>
    <div class="toggles2"><label>Notifications <select id="cs-notify"><option value="">default</option><option value="true" ${cs.notify === true ? 'selected' : ''}>always</option><option value="false" ${cs.notify === false ? 'selected' : ''}>never</option></select></label>
    <label>Latency alert at least <input id="cs-lat" type="number" min="0" step="1" style="width:70px" value="${cs.latency_min_ms || ''}" placeholder="${(c.kind === 'http' ? SET?.latency_min_ms_http : SET?.latency_min_ms) ?? ''}"> ms above normal</label>
    <button class="btn primary" id="cs-save">Save</button><span id="cs-msg" class="muted"></span></div></div>`;
  box.innerHTML = h;
  updateDetailHead(c);
  const [d, inc] = await Promise.all([series(st.sel, st.range), api(`monitor/incidents?check=${encodeURIComponent(c.id)}&limit=100`).catch(() => null)]);
  if (box.dataset.shown !== keyOf(c)) return;
  const mine = inc ? inc.current.concat(inc.past).filter(i => i.by === c.by || i.by === 'netbird') : [];
  const marks = mine.map(i => incMark(i, !!st.mark && Math.abs(Date.parse(i.start) - st.mark.t0) < 1000));
  if (st.mark && !marks.some(m => m.sel)) marks.push({ ...st.mark, sel: true });
  const t0 = Date.now() - RANGE_H[st.range] * 36e5, inWindow = marks.filter(m => (m.open ? Date.now() : m.t1) >= t0).length;
  $('#ch-lat').innerHTML = latencySVG(d, 760, 190, { marks });
  $('#ch-stats').innerHTML = latencyStats(d);
  $('#ch-loss').innerHTML = lossSVG(d, 760, 60, { marks });
  $('#ch-inclegend').innerHTML = (inWindow ? `<span><i class="gmark k-warn" style="height:9px"></i><i class="gmark k-down" style="height:9px;margin-left:-2px"></i>incidents (${inWindow})</span>` : '') +
    (st.mark ? ` <span><i class="gmark k-warn sel" style="height:9px"></i>selected <button class="linkbtn" data-unmark="1">clear</button></span>` : '');
  $('#devents').innerHTML = mine.length ? inc.current.filter(i => mine.includes(i)).map(incRowNow).concat(inc.past.filter(i => mine.includes(i)).map(incRowPast)).join('') : '<span class="muted">No incidents for this check.</span>';
  renderCompare();
  if (c.kind === 'ping') api(`monitor/route?check=${encodeURIComponent(c.id)}&by=${encodeURIComponent(c.by)}`).then(renderRoute).catch(() => $('#route').innerHTML = '<span class="muted">no route data</span>');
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
    const i = c[0], range = rangeFor(i.start), open = !i.end && i.kind !== 'route';
    const span = i.kind === 'route' ? when(i.start) : open ? `since ${when(i.start)} · for ${dur(Date.now() - Date.parse(i.start))}` : `${when(i.start)} · ${dur(Date.parse(i.end) - Date.parse(i.start))}`;
    return `<div class="gcard" data-k="${esc(incKey(i))}" data-start="${esc(i.start)}"${i.end ? ` data-end="${esc(i.end)}"` : ''}>
      <div class="gtitle"><span>${INC_ICON[i.kind] || ''}</span><b>${esc(i.name)}</b><span class="badge ${open ? (i.kind === 'down' ? 'down' : 'warn') : ''}">${esc(INC_LABEL[i.kind] || i.kind)}${open ? '' : i.kind === 'route' ? '' : ' · resolved'}</span>${c.length > 1 ? `<span class="muted">+${c.length - 1} other check${c.length > 2 ? 's' : ''} at the same time</span>` : ''}<span class="grow"></span><span class="muted">${esc(span)} · ${range}</span></div>
      <div class="chart" id="gc-${n}"><div class="muted" style="padding:10px">loading…</div></div></div>`;
  }).join('');
  cl.forEach((c, n) => {
    const i = c[0], range = rangeFor(i.start);
    series(incKey(i), range).then(d => { const el = $('#gc-' + n); if (el) el.innerHTML = latencySVG(d, 760, 120, { range, marks: [incMark(i, true)] }); });
  });
}
function updateDetailHead(c) {
  const el = $('#dhead'); if (!el) return;
  const l = c.last || {};
  el.innerHTML = `<h2><span class="dot ${c.state}"></span> ${esc(c.name)}<button class="xbtn" data-deselect="1" title="close (or click the check in the list again)">×</button></h2>
    <div class="muted mono">${esc(c.kind)} ${esc(c.target)}${c.port ? ':' + c.port : ''} · every ${c.interval} s · by ${esc(c.by)}${c.node ? ` · <a href="./">on the map</a>` : ''}</div>
    <div class="badges"><span class="badge ${c.state}">${esc(c.state)}</span>${(c.alerts || []).filter(a => a !== c.state).map(a => `<span class="badge warn">${esc(KIND_LABEL[a] || a)}</span>`).join('')}${c.muted_until ? `<span class="badge">muted until ${when(c.muted_until)}</span>` : ''}${c.since ? `<span class="badge down">down for ${ago(c.since)}</span>` : ''}</div>
    <div class="avail"><div>now<b>${l.received ? fmtMs(l.med) : '–'}</b></div><div>normal (24 h)<b>${fmtMs(c.baseline)}</b></div><div>loss<b>${l.sent ? Math.round(l.loss * 100) + '%' : '–'}</b></div>${['1d', '7d', '30d'].map(r => `<div>uptime ${r}<b>${pct(c.avail?.[r])}</b></div>`).join('')}${l.cert_expiry ? `<div>certificate<b>${esc(l.cert_expiry.slice(0, 10))}</b></div>` : ''}${c.route_hops ? `<div>route<b>${c.route_hops} hops</b></div>` : ''}</div>
    ${c.reason ? `<div class="reason ${c.state}"><b>${esc(c.state)}:</b> ${esc(c.reason)}</div>` : ''}
    ${l.error && !(c.reason || '').includes(l.error) ? `<div class="muted">last error: ${esc(l.error)}</div>` : ''}`;
}
function axes(W, H, L, B, t0, t1, ymax, unit) {
  let s = '';
  for (let i = 0; i <= 3; i++) { const v = ymax * i / 3, y = (H - B) - v / ymax * (H - B - 6); s += `<line x1="${L}" x2="${W}" y1="${y}" y2="${y}" class="ggrid"/><text x="${L - 4}" y="${y + 3}" text-anchor="end" class="gtext">${v >= 10 ? Math.round(v) : v.toFixed(1)}</text>`; }
  for (let i = 0; i <= 4; i++) { const t = t0 + (t1 - t0) * i / 4, x = L + (W - L) * i / 4; s += `<text x="${x}" y="${H - 3}" text-anchor="${i === 0 ? 'start' : i === 4 ? 'end' : 'middle'}" class="gtext">${new Date(t).toLocaleString([], (t1 - t0) > 3 * 864e5 ? { month: 'short', day: '2-digit' } : { hour: '2-digit', minute: '2-digit' })}</text>`; }
  return s + `<text x="${L + 2}" y="10" class="gtext">${unit}</text>`;
}
// SmokePing-style: per display bucket, every value of the points in it (min / median / max of each
// minute) is stacked as grey "smoke" (darker towards the middle), the median is a line coloured by loss.
const LOSS_STEPS = [[0, '#26c000', '0'], [0.05, '#00b8ff', '≤ 5%'], [0.1, '#0059ff', '≤ 10%'], [0.2, '#7e00ff', '≤ 20%'], [0.5, '#dd00ff', '≤ 50%'], [1, '#ff0000', '> 50%']];
const lossColor = l => (LOSS_STEPS.find(([m]) => l <= m) || LOSS_STEPS[LOSS_STEPS.length - 1])[1];
function buckets(d, W, L, range) {
  const t1 = Date.now(), t0 = t1 - RANGE_H[range] * 36e5, step = d.step || 60;
  // at least 5 source points per bucket (real spread), and no thinner than ~2.5 px
  const want = (t1 - t0) / 1000 / ((W - L) / 2.5);
  const bs = Math.max(5 * step, Math.ceil(want / step) * step), out = new Map();
  d.points.forEach(p => {
    const t = Date.parse(p.t), k = Math.floor(t / 1000 / bs) * bs;
    let b = out.get(k);
    if (!b) out.set(k, b = { t: k * 1000, vals: [], meds: [], n: 0, lost: 0, pts: 0 });
    b.pts++;
    const n = p.n || 1;
    b.n += n; b.lost += p.loss * n;
    if (p.ok) { b.vals.push(p.min, p.med, p.max); b.meds.push(p.med); }
  });
  const list = [...out.values()].sort((a, b) => a.t - b.t);
  list.forEach(b => { b.vals.sort((x, y) => x - y); b.meds.sort((x, y) => x - y); b.med = b.meds.length ? b.meds[Math.floor(b.meds.length / 2)] : null; b.loss = b.n ? b.lost / b.n : 1; });
  return { list, bs, t0, t1 };
}
// incident spans: every incident of the check tinted by kind, the selected one outlined
function markSVG(W, H, L, B, t0, t1, marks) {
  const x = t => L + (t - t0) / (t1 - t0) * (W - L);
  return (marks || []).map(m => {
    const a = Math.max(L, x(m.t0)), b = Math.min(W, x(m.open ? Date.now() : m.t1));
    if (b < L || a > W) return '';
    const cls = 'gmark ' + (m.kind === 'down' ? 'k-down' : m.kind === 'route' ? 'k-route' : 'k-warn') + (m.sel ? ' sel' : '');
    const label = `${INC_LABEL[m.kind] || 'incident'}: ${when(new Date(m.t0))}${m.kind === 'route' ? '' : m.open ? ' – now' : ' – ' + when(new Date(m.t1))}`;
    return `<rect x="${a}" y="2" width="${Math.max(m.kind === 'route' ? 1.5 : 3, b - a)}" height="${H - B - 2}" class="${cls}"><title>${esc(label)}</title></rect>`;
  }).join('');
}
const incMark = (i, sel) => ({ t0: Date.parse(i.start), t1: i.end ? Date.parse(i.end) : Date.now(), open: !i.end && i.kind !== 'route', kind: i.kind, sel });
function latencySVG(d, W, H, o = {}) {
  if (!d || !d.points?.length) return '<div class="muted" style="padding:10px">No data in this range yet.</div>';
  const range = o.range || st.range, L = 38, B = 16, { list, bs, t0, t1 } = buckets(d, W, L, range);
  const meds = list.filter(b => b.med != null).map(b => b.med).sort((a, b) => a - b);
  const p95 = meds.length ? meds[Math.floor(meds.length * 0.95)] : 1;
  const top = Math.max(1, ...list.map(b => b.vals[b.vals.length - 1] || 0));
  const ymax = Math.max(1, Math.min(top, p95 * 3)) * 1.1;
  const x = t => L + (t - t0) / (t1 - t0) * (W - L), y = v => (H - B) - Math.min(v, ymax) / ymax * (H - B - 6);
  const bw = Math.max(1, (W - L) * bs * 1000 / (t1 - t0));
  let s = `<svg viewBox="0 0 ${W} ${H}">` + axes(W, H, L, B, t0, t1, ymax, 'ms') + markSVG(W, H, L, B, t0, t1, o.marks), line = '';
  list.forEach(b => {
    const xx = x(b.t); if (xx + bw < L) return;
    const x0 = Math.max(L, xx), w = Math.min(bw, xx + bw - x0);
    if (b.med == null) { s += `<rect x="${x0}" y="6" width="${w}" height="${H - B - 6}" class="gdown"><title>${when(b.t)}: no answer</title></rect>`; return; }
    const v = b.vals, layers = Math.floor(v.length / 2);
    for (let i = 0; i < layers; i++) {
      const lo = v[i], hi = v[v.length - 1 - i];
      s += `<rect x="${x0}" y="${y(hi)}" width="${w}" height="${Math.max(0.6, y(lo) - y(hi))}" class="gsmoke" style="opacity:${(0.75 / layers).toFixed(3)}"/>`;
    }
    line += `<rect x="${x0}" y="${y(b.med) - 1}" width="${Math.max(w, 1.2)}" height="2" fill="${lossColor(b.loss)}"/>`;
    s += `<rect x="${x0}" y="6" width="${w}" height="${H - B - 6}" fill="transparent"><title>${when(b.t)} (${Math.round(bs / 60)} min): median ${fmtMs(b.med)}, ${fmtMs(v[0])} – ${fmtMs(v[v.length - 1])}, loss ${Math.round(b.loss * 100)}%</title></rect>`;
  });
  return s + line + '</svg>';
}
function latencyStats(d) {
  if (!d || !d.points?.length) return '';
  const ok = d.points.filter(p => p.ok);
  if (!ok.length) return '';
  const m = ok.map(p => p.med), avg = m.reduce((a, b) => a + b, 0) / m.length;
  const sd = Math.sqrt(m.reduce((a, b) => a + (b - avg) ** 2, 0) / m.length);
  let n = 0, lost = 0; d.points.forEach(p => { const k = p.n || 1; n += k; lost += p.loss * k; });
  const sorted = [...m].sort((a, b) => a - b);
  return `<div class="lstats"><span>median avg <b>${fmtMs(avg)}</b></span><span>min <b>${fmtMs(sorted[0])}</b></span><span>max <b>${fmtMs(sorted[sorted.length - 1])}</b></span><span>std dev <b>${fmtMs(sd)}</b></span><span>loss avg <b>${n ? (lost / n * 100).toFixed(2) : '–'}%</b></span></div>`;
}
function lossSVG(d, W, H, o = {}) {
  if (!d || !d.points?.length) return '';
  const L = 38, B = 16, t1 = Date.now(), t0 = t1 - RANGE_H[o.range || st.range] * 36e5;
  const x = t => L + (t - t0) / (t1 - t0) * (W - L), bw = Math.max(1, (W - L) * d.step * 1000 / (t1 - t0));
  let s = `<svg viewBox="0 0 ${W} ${H}">` + axes(W, H, L, B, t0, t1, 100, '%') + markSVG(W, H, L, B, t0, t1, o.marks);
  d.points.forEach(p => { if (p.loss <= 0) return; const xx = x(Date.parse(p.t)); if (xx < L) return; const h = p.loss * (H - B - 6); s += `<rect x="${xx}" y="${H - B - h}" width="${bw}" height="${h}" class="gloss"><title>${when(p.t)}: ${Math.round(p.loss * 100)}% loss</title></rect>`; });
  return s + '</svg>';
}
async function renderCompare() {
  const el = $('#cmp'); if (!el) return;
  const keys = [st.sel, ...[...st.compare].filter(k => k !== st.sel)].slice(0, 8);
  if (keys.length < 2) { el.innerHTML = '<p class="muted">Alt+click other checks in the list to compare their medians here.</p>'; return; }
  const data = await Promise.all(keys.map(k => series(k, st.range)));
  const W = 760, H = 190, L = 38, B = 16, t1 = Date.now(), t0 = t1 - RANGE_H[st.range] * 36e5;
  const all = data.flatMap(d => (d?.points || []).filter(p => p.ok).map(p => p.med)).sort((a, b) => a - b);
  const ymax = Math.max(1, all.length ? all[Math.floor(all.length * 0.98)] * 1.2 : 1);
  const x = t => L + (t - t0) / (t1 - t0) * (W - L), y = v => (H - B) - Math.min(v, ymax) / ymax * (H - B - 6);
  let s = `<div class="chart"><svg viewBox="0 0 ${W} ${H}">` + axes(W, H, L, B, t0, t1, ymax, 'ms');
  data.forEach((d, i) => {
    let path = '', pen = false;
    (d?.points || []).forEach(p => { const xx = x(Date.parse(p.t)); if (xx < L || !p.ok) { pen = false; return; } path += (pen ? 'L' : 'M') + xx.toFixed(1) + ',' + y(p.med).toFixed(1); pen = true; });
    s += `<path d="${path}" fill="none" stroke="${PALETTE[i % PALETTE.length]}" stroke-width="1.5"/>`;
  });
  s += '</svg></div><div class="legend2">' + keys.map((k, i) => `<span><i style="background:${PALETTE[i % PALETTE.length]}"></i>${esc(findCheck(k)?.name || k)}</span>`).join('') + '</div>';
  el.innerHTML = s;
}
function hopsTable(r) {
  return `<table class="t hops"><tr><th>#</th><th>address</th><th>name</th><th>rtt</th></tr>` + (r.hops || []).map(h =>
    `<tr><td>${h.ttl}</td><td class="mono">${esc(h.ip || '*')}</td><td>${esc(h.name || '')}</td><td class="mono">${h.ip ? fmtMs(h.rtt) : ''}</td></tr>`).join('') + '</table>';
}
function renderRoute(info) {
  const el = $('#route'); if (!el) return;
  if (!info.current) { el.innerHTML = '<span class="muted">No traceroute yet (every 10 minutes).</span>'; return; }
  const cur = info.current;
  let h = `<div class="muted">${cur.reached ? 'reaches the target' : 'does not reach the target'} in ${cur.hops.length} hops · traced ${when(cur.time)}${cur.error ? ' · ' + esc(cur.error) : ''}</div>` + hopsTable(cur);
  if (info.candidate) h += `<p class="warnc">A different route was seen once at ${when(info.candidate.time)} – waiting for confirmation.</p>`;
  const hist = (info.history || []).slice().reverse();
  if (hist.length > 1) {
    h += '<h3>Route history</h3><table class="t"><tr><th>from</th><th>until</th><th>hops</th><th>path</th></tr>' + hist.map((e, i) =>
      `<tr class="click" data-hist="${i}"><td>${when(e.from)}</td><td>${when(e.until)}</td><td>${e.route.hops.length}</td><td class="mono">${esc(e.route.hops.filter(x => x.ip).map(x => x.name || x.ip).slice(1, 6).join(' › '))}</td></tr>`).join('') + '</table><div id="histhops"></div>';
  }
  el.innerHTML = h;
  el.querySelectorAll('[data-hist]').forEach(tr => tr.addEventListener('click', () => { $('#histhops').innerHTML = hopsTable(hist[+tr.dataset.hist].route); }));
}

// ---------- incidents ----------
const incPast = { list: [], before: '', more: false };
let incCurrent = [];
async function renderIncidents(more) {
  const box = $('#v-incidents');
  if (st.incLog) return renderEventLog(more);
  const r = await api(`monitor/incidents?limit=100${more && incPast.before ? '&before=' + encodeURIComponent(incPast.before) : ''}`).catch(() => null);
  if (!r) { box.innerHTML = '<p class="muted">Incidents not available.</p>'; return; }
  if (!more) { incPast.list = []; incCurrent = r.current; }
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
  h += `<h3>Now <span class="cnt">${now.length}</span></h3><div class="card">${now.length ? clusters(now).map(c => clusterRow(c, true)).join('') : '<span class="muted">Nothing going on right now.</span>'}${!st.incOffline && offlineNow ? `<div class="muted" style="margin-top:6px">${offlineNow} peer${offlineNow > 1 ? 's are' : ' is'} offline in NetBird (not an outage) – tick "peers going offline" to list them.</div>` : ''}</div>`;
  h += '<h3>Earlier</h3>';
  if (!past.length) h += '<div class="card muted">No past incidents.</div>';
  let day = '';
  clusters(past).forEach(c => {
    const i = c[0], label = dayLabel(new Date(i.end || i.start));
    if (label !== day) { h += (day ? '</div>' : '') + `<div class="day">${esc(label)}</div><div class="card">`; day = label; }
    h += clusterRow(c, false);
  });
  if (day) h += '</div>';
  if (incPast.more) h += '<button class="btn" id="incmore">load older</button>';
  box.innerHTML = h;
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
  const f = c[0], names = c.map(i => i.name), shown = names.slice(0, 5).join(', ') + (names.length > 5 ? ` +${names.length - 5} more` : '');
  const t0 = Math.min(...c.map(i => Date.parse(i.start))), t1 = Math.max(...c.map(i => i.end ? Date.parse(i.end) : 0));
  const right = now ? `<b>for ${dur(Date.now() - t0)}</b><div class="muted">since ${when(new Date(t0))}</div>`
    : t1 ? `<b>${dur(t1 - t0)}</b><div class="muted">${when(new Date(t0))} – ${new Date(t1).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</div>` : `<b>ended</b><div class="muted">from ${when(new Date(t0))}</div>`;
  return `<details class="incg"><summary class="inc ${now ? '' : 'past'}"><span class="ic">${INC_ICON[f.kind] || ''}</span>
    <div class="ib"><div class="it"><b>${c.length} checks</b> <span class="badge ${now && f.kind === 'down' ? 'down' : now ? 'warn' : ''}">${esc(INC_LABEL[f.kind] || f.kind)}${now ? '' : ' · resolved'}</span><span class="muted fold1">▸ show</span></div><div class="im">${esc(shown)}</div></div>
    <div class="iw">${right}</div></summary><div class="incg-body">${c.map(now ? incRowNow : incRowPast).join('')}</div></details>`;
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
    ${num('route_confirm', 'Route change after', 'traceroutes in a row showing the new route (every 10 min)')}
    ${num('cert_days', 'Certificate warning', 'days before expiry')}
    </div></div>
    <h3>Send to Telegram</h3><div class="card"><div class="toggles2">${Object.keys(KIND_LABEL).map(k => `<label><input type="checkbox" data-notify="${k}" ${SET.notify[k] ? 'checked' : ''}> ${KIND_ICON[k]} ${esc(KIND_LABEL[k])}</label>`).join('')}</div>
    <p class="muted">${n.via ? `Sending via ${esc(n.via)}.` : 'No Telegram bot configured (NETMAP_TELEGRAM_TOKEN + NETMAP_TELEGRAM_CHAT).'} ${n.last_ok ? 'Last message ' + ago(n.last_ok) + ' ago.' : ''} ${n.last_error ? '<span class="bad">Last error: ' + esc(n.last_error) + '</span>' : ''} ${n.pending ? n.pending + ' waiting.' : ''}</p>
    <button class="btn" id="s-test" ${n.via ? '' : 'disabled'}>Send a test message</button> <span id="s-testmsg" class="muted"></span></div>
    <button class="btn primary" id="s-save">Save rules</button> <span id="s-msg" class="muted"></span>
    <h3>What the states mean</h3><div class="card states-help">
      <div><span class="dot up"></span><b>up</b> – the last check answered (one lost echo in a burst is normal noise, it only shows in the chart).</div>
      <div><span class="dot degraded"></span><b>degraded</b> – still reachable, but something is off: the last check got no answer at all (not often enough yet for "down"), latency is far above its normal level, packet loss is high over the last 5 checks, or the certificate expires soon.</div>
      <div><span class="dot down"></span><b>down</b> – no answer ${SET.down_after} checks in a row (about ${SET.down_after} minutes; ping: all echoes lost, TCP: no connection, HTTPS: no response or HTTP 5xx). Up again after ${SET.up_after} good checks. Down is what opens an incident and sends a Telegram message.</div>
      <div><span class="dot offline"></span><b>offline</b> – only for NetBird peers: NetBird itself says the peer isn't connected (laptop closed, client stopped). That's not treated as an outage – no down alert, no Telegram by default; a down that was open is closed as "cleared".</div>
      <div><span class="dot unknown"></span><b>unknown</b> – no result for 3 intervals (just started, or the target needs a probe nobody runs).</div></div>
    <h3>Muted checks</h3><div class="card">${Object.entries(SET.checks || {}).filter(([, c]) => c.mute_until && new Date(c.mute_until) > new Date()).map(([id, c]) => `<div>${esc(id)} until ${when(c.mute_until)}</div>`).join('') || '<span class="muted">none</span>'}</div>`;
}

// ---------- events wiring ----------
document.addEventListener('click', async e => {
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
  const gh = e.target.closest('[data-g]');
  if (gh) { st.open[gh.dataset.g] = !gh.classList.contains('open'); saveOpen(); renderChecks(); return; }
  if (e.target.closest('[data-fold]')) { const v = e.target.closest('[data-fold]').dataset.fold === 'open'; document.querySelectorAll('#crows [data-g]').forEach(g => st.open[g.dataset.g] = v); if (v) (OV.checks || []).forEach(c => { const [a, b] = c.group || ['Other']; st.open[a] = true; if (b) st.open[a + '›' + b] = true; }); saveOpen(); renderChecks(); return; }
  const tile = e.target.closest('.tile[data-state]');
  if (tile) { location.hash = 'checks?state=' + tile.dataset.state; return; }
  const sb = e.target.closest('#cstates [data-s]');
  if (sb) { const s = sb.dataset.s; st.states.has(s) ? st.states.delete(s) : st.states.add(s); syncHash(); renderChecks(); return; }
  if (e.target.closest('[data-clear-filters]')) { st.states.clear(); st.q = ''; st.group = ''; $('#cq').value = ''; $('#cgroup').value = ''; syncHash(); renderChecks(); return; }
  if (e.target.closest('[data-clear-compare]')) { st.compare.clear(); renderChecks(); renderCompare(); return; }
  if (e.target.closest('[data-deselect]')) { deselect(); return; }
  if (e.target.closest('[data-unmark]')) { st.mark = null; $('#cdetail').dataset.shown = ''; renderDetail(); return; }
  const rg = e.target.closest('[data-range]');
  if (rg) { st.range = rg.dataset.range; renderDetail(); return; }
  const mu = e.target.closest('[data-mute]');
  if (mu) { const c = findCheck(st.sel); if (!c) return; SET = await send('POST', 'monitor/mute', { check: c.id, minutes: +mu.dataset.mute }); await load(); return; }
  if (e.target.id === 'cs-save') {
    const c = findCheck(st.sel); if (!c) return;
    SET = SET || await api('monitor/settings');
    const cs = SET.checks[c.id] || {}, v = $('#cs-notify').value, lat = parseFloat($('#cs-lat').value);
    cs.notify = v === '' ? undefined : v === 'true';
    cs.latency_min_ms = isNaN(lat) ? undefined : lat;
    SET.checks[c.id] = cs;
    SET = await send('PUT', 'monitor/settings', SET); $('#cs-msg').textContent = 'saved'; return;
  }
  if (e.target.id === 's-save') {
    ['down_after', 'up_after', 'latency_factor', 'latency_min_ms', 'latency_min_ms_http', 'latency_minutes', 'loss_percent', 'route_confirm', 'cert_days'].forEach(k => SET[k] = parseFloat($('#s-' + k).value));
    document.querySelectorAll('[data-notify]').forEach(cb => SET.notify[cb.dataset.notify] = cb.checked);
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
route();
load();
setInterval(load, 30000);
})();

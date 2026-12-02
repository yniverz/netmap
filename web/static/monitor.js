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
const KIND_LABEL = { down: 'down', up: 'up', latency: 'latency high', latency_ok: 'latency ok', loss: 'packet loss', loss_ok: 'loss ok', route: 'route changed', cert: 'certificate', offline: 'offline', online: 'online' };
const KIND_ICON = { down: '🔴', up: '🟢', latency: '🟠', latency_ok: '🟢', loss: '🟠', loss_ok: '🟢', route: '🛣', cert: '🔐', offline: '⚪', online: '🟢' };
const RANGES = ['3h', '1d', '7d', '30d', '180d', '1y', '5y'];
const RANGE_H = { '3h': 3, '1d': 24, '7d': 168, '30d': 720, '180d': 4320, '1y': 8760, '5y': 43800 };
const PALETTE = ['#378ADD', '#D85A30', '#639922', '#7F77DD', '#BA7517', '#D4537E', '#0F6E56', '#993C1D'];

let OV = null, SET = null;
const st = { tab: 'overview', sel: null, range: '1d', compare: new Set(), q: '', group: '', sort: 'state', states: new Set(), evKind: '', evProblem: false };
const keyOf = c => c.id + '|' + c.by;
const groupOf = id => id.split(':')[0];
const findCheck = k => (OV?.checks || []).find(c => keyOf(c) === k);

// ---------- routing ----------
function route() {
  const h = location.hash.slice(1);
  const [tab, ...rest] = h.split('/');
  st.tab = ['overview', 'checks', 'events', 'settings'].includes(tab) ? tab : 'overview';
  if (st.tab === 'checks' && rest.length) st.sel = decodeURIComponent(rest.join('/'));
  document.querySelectorAll('#mtabs a').forEach(a => a.classList.toggle('on', a.dataset.t === st.tab));
  document.querySelectorAll('.view').forEach(v => v.classList.toggle('on', v.id === 'v-' + st.tab));
  render();
}
window.addEventListener('hashchange', route);
function openCheck(k) { location.hash = 'checks/' + encodeURIComponent(k); }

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
  if (st.tab === 'checks') { renderChecks(); if (!refresh || st.sel) renderDetail(refresh); }
  if (st.tab === 'events' && !refresh) renderEvents();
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
    `<tr class="click" data-k="${esc(keyOf(x))}"><td><span class="dot ${x.state}"></span> ${esc(x.name)} <span class="muted">· ${esc(x.by)}</span></td><td>${esc(x.state)}</td><td>${(x.alerts || []).map(a => `<span class="badge warn">${esc(KIND_LABEL[a] || a)}</span>`).join(' ')}</td><td>${x.since ? ago(x.since) : ''}</td><td class="mono">${x.last?.received ? fmtMs(x.last.med) : esc((x.last?.error || '').slice(0, 50))}</td></tr>`).join('') + '</table></div>'
    : '<div class="card muted">Nothing wrong right now.</div>';
  h += '<h3>Latest events</h3><div class="card">' + (OV.events.length ? OV.events.map(evRow).join('') : '<span class="muted">No events yet.</span>') + '</div>';
  const slow = OV.checks.filter(x => x.last?.received && x.kind === 'ping').sort((a, b) => b.last.med - a.last.med).slice(0, 8);
  h += '<h3>Highest latency now</h3><div class="card"><table class="t">' + slow.map(x =>
    `<tr class="click" data-k="${esc(keyOf(x))}"><td>${esc(x.name)}</td><td class="mono">${fmtMs(x.last.med)}</td><td>${x.baseline ? '<span class="muted">normal ' + fmtMs(x.baseline) + '</span>' : ''}</td><td>${sparkSVG(x.spark, 120, 22)}</td></tr>`).join('') + '</table></div>';
  $('#v-overview').innerHTML = h;
}
function evRow(e) {
  return `<div class="ev ${e.problem ? '' : 'ok'}" data-k="${esc(e.check + '|' + (e.by === 'netbird' ? 'server' : e.by))}"><span class="t">${when(e.time)}</span><span>${KIND_ICON[e.kind] || ''}</span><span class="m">${esc(e.message)}${e.notified ? ' <span class="muted">· sent</span>' : ''}</span></div>`;
}

// ---------- checks list ----------
function renderChecks() {
  const counts = {};
  OV.checks.forEach(c => counts[c.state] = (counts[c.state] || 0) + 1);
  $('#cstates').innerHTML = ['down', 'degraded', 'up', 'offline', 'unknown'].filter(s => counts[s]).map(s =>
    `<button data-s="${s}" class="${st.states.has(s) ? 'on' : ''}"><span class="dot ${s}"></span> ${s} ${counts[s]}</button>`).join('') +
    (st.compare.size ? `<button data-clear-compare="1">clear compare (${st.compare.size})</button>` : '');
  const q = st.q.toLowerCase();
  let rows = OV.checks.filter(c => (!q || (c.name + ' ' + c.target).toLowerCase().includes(q)) && (!st.group || groupOf(c.id) === st.group) && (!st.states.size || st.states.has(c.state)));
  const rank = { down: 4, degraded: 3, up: 2, offline: 1, unknown: 0 };
  const lat = c => c.last?.received ? c.last.med : 1e9, loss = c => c.last ? c.last.loss : 0;
  const sorts = { state: (a, b) => rank[b.state] - rank[a.state] || a.name.localeCompare(b.name), name: (a, b) => a.name.localeCompare(b.name),
    lat: (a, b) => lat(b) - lat(a), loss: (a, b) => loss(b) - loss(a), avail: (a, b) => (a.avail?.['1d'] ?? 2) - (b.avail?.['1d'] ?? 2) };
  rows.sort(sorts[st.sort]);
  $('#crows').innerHTML = rows.map(c => {
    const k = keyOf(c);
    const sub = [c.kind + (c.port ? ' :' + c.port : ''), c.by, c.last?.received ? fmtMs(c.last.med) : (c.last?.error || '').slice(0, 30), c.last?.loss > 0 && c.last.loss < 1 ? Math.round(c.last.loss * 100) + '% loss' : '', c.avail?.['1d'] >= 0 ? pct(c.avail['1d']) + ' 24h' : ''].filter(Boolean).join(' · ');
    return `<div class="crow ${k === st.sel ? 'sel' : ''}" data-k="${esc(k)}"><span class="dot ${c.state}" title="${esc(c.state)}"></span><span><div class="n">${esc(c.name)}${c.muted_until ? ' 🔕' : ''}</div><div class="s">${esc(sub)}</div></span>${sparkSVG(c.spark, 110, 24)}</div>`;
  }).join('') || '<div class="muted" style="padding:12px">No checks match.</div>';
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
  if (!c) { box.innerHTML = '<p class="muted">Pick a check on the left. Alt+click further checks to compare them.</p>'; return; }
  if (refresh && box.dataset.k === st.sel && box.dataset.range === st.range) { updateDetailHead(c); return; }
  box.dataset.k = st.sel; box.dataset.range = st.range;
  const cs = SET?.checks?.[c.id] || {};
  let h = `<div id="dhead"></div>`;
  h += `<div class="ranges">${RANGES.map(r => `<button data-range="${r}" class="${r === st.range ? 'on' : ''}">${r}</button>`).join('')}</div>`;
  h += `<h3>Latency</h3><div class="chart" id="ch-lat"><div class="muted" style="padding:10px">loading…</div></div>`;
  h += `<div class="legend2"><span><i style="background:var(--line)"></i>min–max</span><span><i style="background:var(--on)"></i>median, no loss</span><span><i style="background:var(--warn)"></i>some loss</span><span><i style="background:var(--bad)"></i>heavy / total loss</span></div>`;
  h += `<h3>Packet loss</h3><div class="chart" id="ch-loss"></div>`;
  h += `<h3>Compare</h3><div id="cmp"></div>`;
  if (c.kind === 'ping') h += `<h3>Route</h3><div id="route" class="card"><span class="muted">loading…</span></div>`;
  h += `<h3>Events</h3><div id="devents" class="card"><span class="muted">loading…</span></div>`;
  h += `<h3>Settings for this check</h3><div class="card"><div class="toggles2">
    <span>Mute notifications:</span>${[[60, '1 h'], [480, '8 h'], [1440, '1 day'], [10080, '7 days'], [0, 'unmute']].map(([m, l]) => `<button class="btn" data-mute="${m}">${l}</button>`).join('')}</div>
    <div class="toggles2"><label>Notifications <select id="cs-notify"><option value="">default</option><option value="true" ${cs.notify === true ? 'selected' : ''}>always</option><option value="false" ${cs.notify === false ? 'selected' : ''}>never</option></select></label>
    <label>Latency alert at least <input id="cs-lat" type="number" min="0" step="1" style="width:70px" value="${cs.latency_min_ms || ''}" placeholder="${SET?.latency_min_ms ?? ''}"> ms above normal</label>
    <button class="btn primary" id="cs-save">Save</button><span id="cs-msg" class="muted"></span></div></div>`;
  box.innerHTML = h;
  updateDetailHead(c);
  const d = await series(st.sel, st.range);
  if (box.dataset.k !== keyOf(c)) return;
  $('#ch-lat').innerHTML = latencySVG(d, 760, 190);
  $('#ch-loss').innerHTML = lossSVG(d, 760, 60);
  renderCompare();
  if (c.kind === 'ping') api(`monitor/route?check=${encodeURIComponent(c.id)}&by=${encodeURIComponent(c.by)}`).then(renderRoute).catch(() => $('#route').innerHTML = '<span class="muted">no route data</span>');
  api(`monitor/events?check=${encodeURIComponent(c.id)}&limit=30`).then(es => { $('#devents').innerHTML = es.length ? es.map(evRow).join('') : '<span class="muted">No events for this check.</span>'; });
}
function updateDetailHead(c) {
  const el = $('#dhead'); if (!el) return;
  const l = c.last || {};
  el.innerHTML = `<h2><span class="dot ${c.state}"></span> ${esc(c.name)}</h2>
    <div class="muted mono">${esc(c.kind)} ${esc(c.target)}${c.port ? ':' + c.port : ''} · every ${c.interval} s · by ${esc(c.by)}${c.node ? ` · <a href="./">on the map</a>` : ''}</div>
    <div class="badges"><span class="badge ${c.state}">${esc(c.state)}</span>${(c.alerts || []).map(a => `<span class="badge warn">${esc(KIND_LABEL[a] || a)}</span>`).join('')}${c.muted_until ? `<span class="badge">muted until ${when(c.muted_until)}</span>` : ''}${c.since ? `<span class="badge down">down for ${ago(c.since)}</span>` : ''}</div>
    <div class="avail"><div>now<b>${l.received ? fmtMs(l.med) : '–'}</b></div><div>normal (24 h)<b>${fmtMs(c.baseline)}</b></div><div>loss<b>${l.sent ? Math.round(l.loss * 100) + '%' : '–'}</b></div>${['1d', '7d', '30d'].map(r => `<div>uptime ${r}<b>${pct(c.avail?.[r])}</b></div>`).join('')}${l.cert_expiry ? `<div>certificate<b>${esc(l.cert_expiry.slice(0, 10))}</b></div>` : ''}${c.route_hops ? `<div>route<b>${c.route_hops} hops</b></div>` : ''}</div>
    ${l.error ? `<div class="muted">last error: ${esc(l.error)}</div>` : ''}`;
}
function axes(W, H, L, B, t0, t1, ymax, unit) {
  let s = '';
  for (let i = 0; i <= 3; i++) { const v = ymax * i / 3, y = (H - B) - v / ymax * (H - B - 6); s += `<line x1="${L}" x2="${W}" y1="${y}" y2="${y}" class="ggrid"/><text x="${L - 4}" y="${y + 3}" text-anchor="end" class="gtext">${v >= 10 ? Math.round(v) : v.toFixed(1)}</text>`; }
  for (let i = 0; i <= 4; i++) { const t = t0 + (t1 - t0) * i / 4, x = L + (W - L) * i / 4; s += `<text x="${x}" y="${H - 3}" text-anchor="${i === 0 ? 'start' : i === 4 ? 'end' : 'middle'}" class="gtext">${new Date(t).toLocaleString([], (t1 - t0) > 3 * 864e5 ? { month: 'short', day: '2-digit' } : { hour: '2-digit', minute: '2-digit' })}</text>`; }
  return s + `<text x="${L + 2}" y="10" class="gtext">${unit}</text>`;
}
function latencySVG(d, W, H) {
  if (!d || !d.points?.length) return '<div class="muted" style="padding:10px">No data in this range yet.</div>';
  const L = 38, B = 16, t1 = Date.now(), t0 = t1 - RANGE_H[st.range] * 36e5, pts = d.points;
  const meds = pts.filter(p => p.ok).map(p => p.med).sort((a, b) => a - b);
  const p95 = meds.length ? meds[Math.floor(meds.length * 0.95)] : 1;
  const ymax = Math.max(1, Math.min(Math.max(1, ...pts.filter(p => p.ok).map(p => p.max)), p95 * 3)) * 1.1;
  const x = t => L + (t - t0) / (t1 - t0) * (W - L), y = v => (H - B) - Math.min(v, ymax) / ymax * (H - B - 6);
  const bw = Math.max(1, (W - L) * d.step * 1000 / (t1 - t0));
  let s = `<svg viewBox="0 0 ${W} ${H}">` + axes(W, H, L, B, t0, t1, ymax, 'ms');
  pts.forEach(p => {
    const xx = x(Date.parse(p.t)); if (xx < L) return;
    if (!p.ok) { s += `<rect x="${xx}" y="6" width="${bw}" height="${H - B - 6}" class="gdown"><title>${when(p.t)}: no answer</title></rect>`; return; }
    s += `<rect x="${xx}" y="${y(p.max)}" width="${bw}" height="${Math.max(1, y(p.min) - y(p.max))}" class="gband"/>`;
    const col = p.loss === 0 ? 'var(--on)' : p.loss < 0.2 ? 'var(--warn)' : 'var(--bad)';
    s += `<rect x="${xx}" y="${y(p.med) - 1}" width="${Math.max(bw, 1.5)}" height="2.2" fill="${col}"><title>${when(p.t)}: ${fmtMs(p.med)} (min ${fmtMs(p.min)}, max ${fmtMs(p.max)}, loss ${Math.round(p.loss * 100)}%)</title></rect>`;
  });
  return s + '</svg>';
}
function lossSVG(d, W, H) {
  if (!d || !d.points?.length) return '';
  const L = 38, B = 16, t1 = Date.now(), t0 = t1 - RANGE_H[st.range] * 36e5;
  const x = t => L + (t - t0) / (t1 - t0) * (W - L), bw = Math.max(1, (W - L) * d.step * 1000 / (t1 - t0));
  let s = `<svg viewBox="0 0 ${W} ${H}">` + axes(W, H, L, B, t0, t1, 100, '%');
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

// ---------- events ----------
let evBefore = 0, evList = [];
async function renderEvents(more) {
  if (!more) { evBefore = 0; evList = []; }
  const page = await api(`monitor/events?limit=200${evBefore ? '&before=' + evBefore : ''}`).catch(() => []);
  evList = evList.concat(page);
  if (page.length) evBefore = page[page.length - 1].id;
  const kinds = [...new Set(evList.map(e => e.kind))];
  const shown = evList.filter(e => (!st.evKind || e.kind === st.evKind) && (!st.evProblem || e.problem));
  $('#v-events').innerHTML = `<div class="toggles2"><label>kind <select id="evkind"><option value="">all</option>${kinds.map(k => `<option value="${k}" ${k === st.evKind ? 'selected' : ''}>${esc(KIND_LABEL[k] || k)}</option>`).join('')}</select></label>
    <label><input type="checkbox" id="evprob" ${st.evProblem ? 'checked' : ''}> problems only</label><span class="muted">${shown.length} of ${evList.length} loaded</span></div>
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
    <h3>Muted checks</h3><div class="card">${Object.entries(SET.checks || {}).filter(([, c]) => c.mute_until && new Date(c.mute_until) > new Date()).map(([id, c]) => `<div>${esc(id)} until ${when(c.mute_until)}</div>`).join('') || '<span class="muted">none</span>'}</div>`;
}

// ---------- events wiring ----------
document.addEventListener('click', async e => {
  const k = e.target.closest('[data-k]');
  if (k && !e.target.closest('input')) {
    if (st.tab === 'checks' && e.altKey) { st.compare.has(k.dataset.k) ? st.compare.delete(k.dataset.k) : st.compare.add(k.dataset.k); renderChecks(); renderCompare(); return; }
    openCheck(k.dataset.k); return;
  }
  const tile = e.target.closest('.tile[data-state]');
  if (tile) { st.states = new Set([tile.dataset.state]); location.hash = 'checks'; return; }
  const sb = e.target.closest('#cstates [data-s]');
  if (sb) { const s = sb.dataset.s; st.states.has(s) ? st.states.delete(s) : st.states.add(s); renderChecks(); return; }
  if (e.target.closest('[data-clear-compare]')) { st.compare.clear(); renderChecks(); renderCompare(); return; }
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
  if (e.target.id === 'evmore') renderEvents(true);
});
document.addEventListener('change', e => {
  if (e.target.id === 'cgroup') { st.group = e.target.value; renderChecks(); }
  if (e.target.id === 'csort') { st.sort = e.target.value; renderChecks(); }
  if (e.target.id === 'evkind') { st.evKind = e.target.value; renderEvents(); }
  if (e.target.id === 'evprob') { st.evProblem = e.target.checked; renderEvents(); }
});
$('#cq').addEventListener('input', e => { st.q = e.target.value; renderChecks(); });

api('monitor/settings').then(s => SET = s).catch(() => { });
route();
load();
setInterval(load, 30000);
})();

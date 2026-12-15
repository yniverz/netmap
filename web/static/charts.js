// netmap charts – shared by the map (app.js) and the monitoring view (monitor.js). No build step.
// SmokePing-style latency chart (grey smoke = spread of the values in each bucket, median coloured by loss),
// loss chart, incident shading, and the "smallest range that fits" rule.
(() => {
'use strict';
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtMs = v => v == null || v < 0 ? '–' : v >= 100 ? Math.round(v) + ' ms' : v.toFixed(1) + ' ms';
const when = t => { const d = new Date(t); return isNaN(d) ? '' : d.toLocaleString([], { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit' }); };
const INC_LABEL = { down: 'down', latency: 'high latency', loss: 'packet loss', cert: 'certificate expiring', route: 'route changed', offline: 'offline in NetBird', shift: 'unusual latency', jitter: 'unusual jitter', pattern: 'pattern changed', learned: 'pattern learned', group: 'many checks at once' };
const INC_ICON = { down: '🔴', latency: '🟠', loss: '🟠', cert: '🔐', route: '🛣', offline: '⚪', shift: '🟡', jitter: '🟡', pattern: '🔁', learned: '🧠', group: '🟣' };
const INSTANT = new Set(['route', 'pattern', 'learned']); // incidents without a duration
const dur = ms => { const s = Math.max(0, ms / 1000); if (s < 60) return Math.round(s) + ' s'; if (s < 3600) return Math.round(s / 60) + ' min'; if (s < 172800) { const h = Math.floor(s / 3600), m = Math.round(s % 3600 / 60); return h + ' h' + (m ? ' ' + m + ' min' : ''); } const d = Math.floor(s / 86400), h = Math.round(s % 86400 / 3600); return d + ' d' + (h ? ' ' + h + ' h' : ''); };
const RANGES = ['3h', '1d', '7d', '30d', '180d', '1y', '5y'];
const RANGE_H = { '3h': 3, '1d': 24, '7d': 168, '30d': 720, '180d': 4320, '1y': 8760, '5y': 43800 };
// the smallest range that shows the incident with a little time before it
function rangeFor(start) {
  const lead = Date.now() - Date.parse(start);
  // fits = its start lies inside the window, with 2 % of the window (at least 5 min) before it
  return RANGES.find(r => lead + Math.max(5 * 60e3, RANGE_H[r] * 36e5 * 0.02) <= RANGE_H[r] * 36e5) || RANGES[RANGES.length - 1];
}
function axes(W, H, L, B, t0, t1, ymax, unit) {
  let s = '';
  for (let i = 0; i <= 3; i++) { const v = ymax * i / 3, y = (H - B) - v / ymax * (H - B - 6); s += `<line x1="${L}" x2="${W}" y1="${y}" y2="${y}" class="ggrid"/><text x="${L - 4}" y="${y + 3}" text-anchor="end" class="gtext">${v >= 10 ? Math.round(v) : v.toFixed(1)}</text>`; }
  for (let i = 0; i <= 4; i++) { const t = t0 + (t1 - t0) * i / 4, x = L + (W - L) * i / 4; s += `<text x="${x}" y="${H - 3}" text-anchor="${i === 0 ? 'start' : i === 4 ? 'end' : 'middle'}" class="gtext">${new Date(t).toLocaleString([], (t1 - t0) > 3 * 864e5 ? { month: 'short', day: '2-digit' } : { hour: '2-digit', minute: '2-digit' })}</text>`; }
  return s + `<text x="${L + 2}" y="10" class="gtext">${unit}</text>`;
}
const LOSS_STEPS = [[0, '#26c000', '0'], [0.05, '#00b8ff', '≤ 5%'], [0.1, '#0059ff', '≤ 10%'], [0.2, '#7e00ff', '≤ 20%'], [0.5, '#dd00ff', '≤ 50%'], [1, '#ff0000', '> 50%']];
const lossColor = l => (LOSS_STEPS.find(([m]) => l <= m) || LOSS_STEPS[LOSS_STEPS.length - 1])[1];
// the median of sorted values (an even count: the middle two averaged – not the upper one)
const median = a => !a.length ? null : a.length % 2 ? a[(a.length - 1) / 2] : (a[a.length / 2 - 1] + a[a.length / 2]) / 2;
function buckets(d, W, L, range) {
  const t1 = Date.now(), t0 = t1 - RANGE_H[range] * 36e5, step = d.step || 60;
  // at least 5 source points per bucket (real spread), and no thinner than ~2.5 px
  const want = (t1 - t0) / 1000 / ((W - L) / 2.5);
  const bs = Math.max(5 * step, Math.ceil(want / step) * step), out = new Map();
  d.points.forEach(p => {
    const t = Date.parse(p.t), k = Math.floor(t / 1000 / bs) * bs;
    let b = out.get(k);
    if (!b) out.set(k, b = { t: k * 1000, vals: [], meds: [], spreads: [], n: 0, lost: 0, pts: 0 });
    b.pts++;
    const n = p.n || 1;
    b.n += n; b.lost += p.loss * n;
    if (p.ok) { b.vals.push(p.min, p.med, p.max); b.meds.push(p.med); b.spreads.push(Math.max(0, p.max - p.med)); }
  });
  const list = [...out.values()].sort((a, b) => a.t - b.t);
  list.forEach(b => { b.vals.sort((x, y) => x - y); b.meds.sort((x, y) => x - y); b.med = median(b.meds); b.loss = b.n ? b.lost / b.n : 1;
    b.spreads.sort((x, y) => x - y);
    b.worst = b.med == null ? null : Math.max(0, b.vals[b.vals.length - 1] - b.med); // slowest echo above the median
    b.typical = median(b.spreads); // typical scatter per measurement
    // the newest bucket is still filling: drawn up to "now" only and faded – a few measurements are no median yet
    b.partial = b.t + bs * 1000 > t1;
    b.expect = Math.round(bs / step);
  });
  return { list, bs, t0, t1 };
}
// a small triangle at the top edge for a value the scale cuts off
// the value of the biggest cut-off outlier, written just below its triangle
const peakLabel = (peak, L, W) => peak ? `<text x="${Math.min(W - 14, Math.max(L + 14, peak.cx)).toFixed(1)}" y="17" text-anchor="middle" class="gpeak">${esc(fmtMs(peak.v))}</text>` : '';
const clipMark = (cx, top, title) => `<path d="M${cx - 3.5} ${top} L${cx + 3.5} ${top} L${cx} ${top - 5} Z" class="gclip"><title>${esc(title)}</title></path>`;

// Jitter: per bucket, how far the slowest echo was above the median (light) and the typical scatter of a
// single measurement (dark – what the anomaly detector judges); dashed = the usual level in this range.
function jitterSVG(d, W, H, o = {}) {
  if (!d || !d.points?.length) return '';
  const range = o.range || '1d', L = 38, B = 16, { list, bs, t0, t1 } = buckets(d, W, L, range);
  const ok = list.filter(b => b.worst != null);
  if (!ok.length) return '';
  const done = ok.filter(b => !b.partial).length ? ok.filter(b => !b.partial) : ok; // the scale ignores the filling bucket
  const typ = done.map(b => b.typical).sort((a, b) => a - b), usual = typ[Math.floor(typ.length / 2)];
  const worst = done.map(b => b.worst).sort((a, b) => a - b), p90 = worst[Math.floor(worst.length * 0.9)];
  const ymax = Math.max(0.2, usual * 4, Math.min(worst[worst.length - 1], p90 * 2)) * 1.1;
  const x = t => L + (t - t0) / (t1 - t0) * (W - L), y = v => (H - B) - Math.min(v, ymax) / ymax * (H - B - 6);
  const bw = Math.max(1, (W - L) * bs * 1000 / (t1 - t0));
  let s = `<svg viewBox="0 0 ${W} ${H}">` + axes(W, H, L, B, t0, t1, ymax, 'ms') + markSVG(W, H, L, B, t0, t1, o.marks), top = '';
  let peak = null; // biggest value above the scale
  ok.forEach(b => {
    const xx = x(b.t); if (xx + bw < L) return;
    const x0 = Math.max(L, xx), w = Math.max(1, Math.min(bw, xx + bw - x0, b.partial ? x(t1) - x0 : bw) - (bw > 3 ? 0.5 : 0));
    const fade = b.partial ? ' opacity="0.45"' : '';
    s += `<rect x="${x0}" y="${y(b.worst)}" width="${w}" height="${Math.max(0.5, y(0) - y(b.worst))}" class="gjw"${fade}/>`;
    s += `<rect x="${x0}" y="${y(b.typical)}" width="${w}" height="${Math.max(0.5, y(0) - y(b.typical))}" class="gjt"${fade}/>`;
    if (b.worst > ymax && !b.partial) {
      top += clipMark(x0 + w / 2, 6, `slowest echo ${fmtMs(b.worst)} above the median – above the scale`);
      if (!peak || b.worst > peak.v) peak = { cx: x0 + w / 2, v: b.worst };
    }
    s += `<rect x="${x0}" y="6" width="${w}" height="${H - B - 6}" fill="transparent"><title>${when(b.t)} (${Math.round(bs / 60)} min): slowest echo ${fmtMs(b.worst)} above the median, typical scatter ${fmtMs(b.typical)}</title></rect>`;
  });
  s += `<line x1="${L}" x2="${W}" y1="${y(usual)}" y2="${y(usual)}" class="gusual"><title>usual scatter in this range: ${fmtMs(usual)}</title></line>`;
  return s + top + peakLabel(peak, L, W) + '</svg>';
}
// incident spans: every incident of the check tinted by kind, the selected one outlined
function markSVG(W, H, L, B, t0, t1, marks) {
  const x = t => L + (t - t0) / (t1 - t0) * (W - L);
  return (marks || []).map(m => {
    const a = Math.max(L, x(m.t0)), b = Math.min(W, x(m.open ? Date.now() : m.t1));
    if (b < L || a > W) return '';
    const cls = 'gmark ' + (m.kind === 'down' ? 'k-down' : INSTANT.has(m.kind) ? 'k-route' : 'k-warn') + (m.sel ? ' sel' : '');
    const label = `${INC_LABEL[m.kind] || 'incident'}: ${when(new Date(m.t0))}${INSTANT.has(m.kind) ? '' : m.open ? ' – now' : ' – ' + when(new Date(m.t1))}${m.note ? '\n' + m.note : ''}`;
    return `<rect x="${a}" y="2" width="${Math.max(INSTANT.has(m.kind) ? 1.5 : 3, b - a)}" height="${H - B - 2}" class="${cls}" data-mark="${m.t0}"><title>${esc(label)}</title></rect>`;
  }).join('');
}
// for one check's chart: a group incident is drawn as that check's own part of it
const incMarkFor = (i, check, sel) => {
  const mb = i.kind === 'group' && (i.members || []).find(m => m.check === check);
  if (mb && mb.from) return { t0: Date.parse(mb.from), t1: mb.to ? Date.parse(mb.to) : Date.now(), open: !mb.to, kind: mb.kind, sel };
  return incMark(i, sel);
};
const incMark = (i, sel) => ({ t0: Date.parse(i.start), t1: i.end ? Date.parse(i.end) : Date.now(), open: !i.end && !INSTANT.has(i.kind), kind: i.kind, sel });
function latencySVG(d, W, H, o = {}) {
  if (!d || !d.points?.length) return '<div class="muted" style="padding:10px">No data in this range yet.</div>';
  const range = o.range || '1d', L = 38, B = 16, { list, bs, t0, t1 } = buckets(d, W, L, range);
  const full = list.filter(b => !b.partial).length ? list.filter(b => !b.partial) : list;
  const meds = full.filter(b => b.med != null).map(b => b.med).sort((a, b) => a - b);
  const p95 = meds.length ? meds[Math.floor(meds.length * 0.95)] : 1;
  const tops = full.map(b => b.vals[b.vals.length - 1] || 0).sort((a, b) => a - b);
  const top = Math.max(1, tops[tops.length - 1] || 0);
  // the scale follows the median (3× its 95th percentile) but also fits the smoke of at least 80 % of the buckets,
  // so a check whose echoes regularly scatter far above the median isn't drawn clipped everywhere; outliers still clip
  const p80top = tops.length ? tops[Math.floor(tops.length * 0.8)] : 0;
  const ymax = Math.max(1, Math.min(top, Math.max(p95 * 3, p80top))) * 1.1;
  const x = t => L + (t - t0) / (t1 - t0) * (W - L), y = v => (H - B) - Math.min(v, ymax) / ymax * (H - B - 6);
  const bw = Math.max(1, (W - L) * bs * 1000 / (t1 - t0));
  let s = `<svg viewBox="0 0 ${W} ${H}">` + axes(W, H, L, B, t0, t1, ymax, 'ms') + markSVG(W, H, L, B, t0, t1, o.marks), line = '', conn = '';
  let peak = null; // biggest value above the scale
  let prev = null; // the previous bucket's median, to join the steps like SmokePing does
  list.forEach(b => {
    const xx = x(b.t); if (xx + bw < L) { prev = null; return; }
    const x0 = Math.max(L, xx), w = Math.max(1, Math.min(bw, xx + bw - x0, b.partial ? x(t1) - x0 : bw));
    const fade = b.partial ? ' opacity="0.45"' : '', note = b.partial ? ` – in progress, ${b.pts} of ${b.expect} measurements` : '';
    if (b.med == null) { prev = null; s += `<rect x="${x0}" y="6" width="${w}" height="${H - B - 6}" class="gdown"><title>${when(b.t)}: no answer</title></rect>`; return; }
    const my = y(b.med);
    if (prev && b.t - prev.t === bs * 1000 && Math.abs(my - prev.my) > 0.4) {
      conn += `<line x1="${x0}" x2="${x0}" y1="${prev.my.toFixed(1)}" y2="${my.toFixed(1)}" class="gconn"/>`; // vertical step between neighbours
    }
    prev = { t: b.t, my };
    const v = b.vals, layers = Math.floor(v.length / 2);
    s += `<g${fade}>`;
    for (let i = 0; i < layers; i++) {
      const lo = v[i], hi = v[v.length - 1 - i];
      s += `<rect x="${x0}" y="${y(hi)}" width="${w}" height="${Math.max(0.6, y(lo) - y(hi))}" class="gsmoke" style="opacity:${(0.75 / layers).toFixed(3)}"/>`;
    }
    s += '</g>';
    line += `<rect x="${x0}" y="${(my - 0.7).toFixed(1)}" width="${Math.max(w, 1.2)}" height="1.4" fill="${lossColor(b.loss)}"${fade}/>`;
    if (v[v.length - 1] > ymax && !b.partial) {
      line += clipMark(x0 + w / 2, 6, `slowest echo ${fmtMs(v[v.length - 1])} – above the scale`);
      if (!peak || v[v.length - 1] > peak.v) peak = { cx: x0 + w / 2, v: v[v.length - 1] };
    }
    s += `<rect x="${x0}" y="6" width="${w}" height="${H - B - 6}" fill="transparent"><title>${when(b.t)} (${Math.round(bs / 60)} min${note}): median ${fmtMs(b.med)}, ${fmtMs(v[0])} – ${fmtMs(v[v.length - 1])}, loss ${Math.round(b.loss * 100)}%</title></rect>`;
  });
  return s + conn + line + peakLabel(peak, L, W) + '</svg>';
}
// summary of everything in the visible range: the median line (avg, lowest, highest, 95th percentile, spread) and
// the single echoes behind the smoke (fastest, slowest), loss and how many measurements got any answer
function latencyStats(d) {
  if (!d || !d.points?.length) return '';
  const ok = d.points.filter(p => p.ok);
  if (!ok.length) return '';
  const m = ok.map(p => p.med), avg = m.reduce((a, b) => a + b, 0) / m.length;
  const sd = Math.sqrt(m.reduce((a, b) => a + (b - avg) ** 2, 0) / m.length);
  let n = 0, lost = 0, answered = 0;
  d.points.forEach(p => { const k = p.n || 1; n += k; lost += p.loss * k; answered += p.ok || 0; });
  const sorted = [...m].sort((a, b) => a - b), p95 = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))];
  const fastest = Math.min(...ok.map(p => p.min || p.med)), slowest = Math.max(...ok.map(p => p.max || p.med));
  const it = (label, v, title) => `<span title="${esc(title)}">${label} <b>${v}</b></span>`;
  return `<div class="lstats">` +
    it('median avg', fmtMs(avg), 'average of the medians in the visible range') +
    it('median low–high', `${fmtMs(sorted[0])} – ${fmtMs(sorted[sorted.length - 1])}`, 'lowest and highest median of a measurement period in the visible range') +
    it('median p95', fmtMs(p95), '95 % of the periods had a median at or below this') +
    it('std dev', fmtMs(sd), 'spread of the medians') +
    it('fastest echo', fmtMs(fastest), 'the single fastest answer in the visible range') +
    it('slowest echo', fmtMs(slowest), 'the single slowest answer in the visible range (top of the smoke)') +
    it('loss avg', n ? (lost / n * 100).toFixed(2) + '%' : '–', 'share of echoes without an answer') +
    it('answered', n ? (answered / n * 100).toFixed(2) + '%' : '–', 'measurements with at least one answer (availability)') +
    `</div>`;
}
function lossSVG(d, W, H, o = {}) {
  if (!d || !d.points?.length) return '';
  const L = 38, B = 16, t1 = Date.now(), t0 = t1 - RANGE_H[o.range || '1d'] * 36e5;
  const x = t => L + (t - t0) / (t1 - t0) * (W - L), bw = Math.max(1, (W - L) * d.step * 1000 / (t1 - t0));
  const top = o.max || 1; // the scale's top as a share (o.max < 1 zooms in on small values)
  let s = `<svg viewBox="0 0 ${W} ${H}">` + axes(W, H, L, B, t0, t1, top * 100, '%') + markSVG(W, H, L, B, t0, t1, o.marks);
  d.points.forEach(p => { if (p.loss <= 0) return; const xx = x(Date.parse(p.t)); if (xx < L) return; const h = Math.min(1, p.loss / top) * (H - B - 6); s += `<rect x="${xx}" y="${H - B - h}" width="${bw}" height="${h}" class="gloss"><title>${when(p.t)}: ${Math.round(p.loss * 100)}% loss</title></rect>`; });
  return s + '</svg>';
}
// several paths' medians on top of each other (one line each), e.g. one target seen from every probe;
// list = [{ d: series, color, label }]. Gaps (no answer, no data) break the line.
function linesSVG(list, W, H, o = {}) {
  const L = 38, B = 16, t1 = Date.now(), t0 = t1 - RANGE_H[o.range || '1d'] * 36e5;
  const all = list.flatMap(x => (x.d?.points || []).filter(p => p.ok && Date.parse(p.t) >= t0).map(p => p.med)).sort((a, b) => a - b);
  if (!all.length) return '<div class="muted" style="padding:10px">No data in this range yet.</div>';
  const ymax = Math.max(1, all[Math.min(all.length - 1, Math.floor(all.length * 0.98))] * 1.2);
  const x = t => L + (t - t0) / (t1 - t0) * (W - L), y = v => (H - B) - Math.min(v, ymax) / ymax * (H - B - 6);
  let s = `<svg viewBox="0 0 ${W} ${H}">` + axes(W, H, L, B, t0, t1, ymax, 'ms') + markSVG(W, H, L, B, t0, t1, o.marks);
  list.forEach(({ d, color, label }) => {
    // one point per ~3 px (the median of the medians in it), so several lines stay readable
    const step = (d?.step || 60) * 1000, bs = Math.max(step, Math.ceil((t1 - t0) / ((W - L) / 3) / step) * step), by = new Map();
    (d?.points || []).forEach(p => {
      const t = Date.parse(p.t); if (t < t0) return;
      const k = Math.floor(t / bs); let b = by.get(k); if (!b) by.set(k, b = []);
      if (p.ok) b.push(p.med);
    });
    let path = '', last = null;
    [...by.keys()].sort((a, b) => a - b).forEach(k => {
      const m = by.get(k).sort((a, b) => a - b);
      if (!m.length) { last = null; return; }
      path += (last != null && k - last === 1 ? 'L' : 'M') + x((k + 0.5) * bs).toFixed(1) + ',' + y(median(m)).toFixed(1); last = k;
    });
    s += `<path d="${path}" fill="none" stroke="${color}" stroke-width="1.4" stroke-linejoin="round"><title>${esc(label)}</title></path>`;
  });
  return s + '</svg>';
}
// a small 24-hour sparkline: values in ms, -1 = no answer (red), -2 = no data (blank)
function sparkSVG(sp, W, H) {
  if (!sp || !sp.length) return `<svg class="spark" width="${W}" height="${H}"></svg>`;
  const vals = sp.filter(v => v >= 0).sort((a, b) => a - b);
  const max = Math.max(1, vals.length ? vals[Math.floor(vals.length * 0.95)] * 1.4 : 1), bw = W / sp.length;
  let s = `<svg class="spark" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">`;
  sp.forEach((v, i) => {
    if (v === -1) s += `<rect x="${(i * bw).toFixed(1)}" y="0" width="${bw.toFixed(1)}" height="${H}" class="gdown"/>`;
    else if (v >= 0) s += `<rect x="${(i * bw).toFixed(1)}" y="${(H - 2 - Math.min(v, max) / max * (H - 4)).toFixed(1)}" width="${Math.max(1, bw - 0.5).toFixed(1)}" height="2" class="sparkv"/>`;
  });
  return s + '</svg>';
}
window.NetmapCharts = { INSTANT, incMarkFor, esc, fmtMs, when, INC_LABEL, INC_ICON, dur, RANGES, RANGE_H, LOSS_STEPS, lossColor, incMark, rangeFor, axes, buckets, markSVG, latencySVG, latencyStats, lossSVG, jitterSVG, clipMark, linesSVG, sparkSVG };
})();

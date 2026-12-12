// geo.js – the Geo route map of the Sites view: the probes' traceroutes on a real map. Every router is placed
// where it is (GET /api/v1/geo: the overlay, the sites' own addresses, a city code in its name, or a language
// model's reading of the name – checked against how fast it answered), routers of one city are one stop, and the
// routes run between sites and cities as coloured lanes per start site. A route that suddenly runs via Amsterdam
// instead of Frankfurt shows as a line to Amsterdam, and the list under the map names routes whose cities changed.
//
// Zoom is semantic: the map scales, stops and labels keep their size, so zooming in pulls bunched stops apart;
// a city whose routers fit around it at the current zoom opens into a ring of its routers, and the lanes then run
// router to router. Clicking a city or a bundle zooms to it (and pins its routes, as on the other route maps);
// scroll or pinch zooms, Shift + scroll or drag moves, the buttons zoom or fit the whole map.
(function () {
  'use strict';
  const LANE = 4.2, FAR = 2500; // km from the sites beyond which a stop is pinned to the map's edge
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const ip4 = a => a.split('.').reduce((n, o) => n * 256 + (+o), 0);
  const inRanges = (ip, ranges) => /^\d+\.\d+\.\d+\.\d+$/.test(ip || '') && (ranges || []).some(c => {
    const [net, bits] = c.split('/'), span = 2 ** (32 - (bits == null ? 32 : +bits)); return Math.floor(ip4(ip) / span) === Math.floor(ip4(net) / span); });
  const km = (a, b) => { const r = Math.PI / 180, dp = (b.lat - a.lat) * r, dl = (b.lon - a.lon) * r;
    const h = Math.sin(dp / 2) ** 2 + Math.cos(a.lat * r) * Math.cos(b.lat * r) * Math.sin(dl / 2) ** 2; return 12742 * Math.asin(Math.min(1, Math.sqrt(h))); };
  const short = h => h.name ? h.name.replace(/\.$/, '').split('.').slice(0, 2).join('.') : h.ip;

  // ---------- model: every route as steps (site, city, anchor), each with its routers ----------
  function stepsOf(r, hops, o) {
    const site = id => o.sites.find(s => s.id === id), from = site(r.from), to = r.to ? site(r.to) : null;
    const own = (from?.ranges || []).concat(to?.ranges || []);
    const hs = (hops || []).filter(h => h.ip && !inRanges(h.ip, own));
    if (r.reached && hs.length) hs.pop(); // the target itself is the end
    const placed = hs.map(h => {
      const g = o.geo.hops?.[h.ip];
      if (g?.source === 'own' && site(g.detail)?.location) return { h, g, id: 'S:' + g.detail };
      if (g && g.city && g.lat != null) return { h, g, id: 'C:' + g.city + '|' + g.lat.toFixed(2) + '|' + g.lon.toFixed(2) };
      return { h, g, id: null };
    });
    // a router of unknown place between two of one city is in that city
    placed.forEach((p, i) => {
      if (p.id) return;
      const a = placed.slice(0, i).reverse().find(q => q.id && !q.between), b = placed.slice(i + 1).find(q => q.id && !q.between);
      if (a && b && a.id === b.id && a.id.startsWith('C:')) { p.id = a.id; p.g = { ...a.g, source: 'between', detail: '', confidence: '' }; p.between = true; }
    });
    const steps = [{ id: 'S:' + r.from, routers: [], unknown: [] }];
    let unk = [];
    for (const p of placed) {
      if (!p.id) { unk.push(p); continue; }
      const last = steps[steps.length - 1];
      if (last.id === p.id) { last.routers.push(...unk, p); unk = []; continue; }
      steps.push({ id: p.id, routers: [p], unknown: unk, g: p.g }); unk = [];
    }
    const tgt = r.to ? 'S:' + r.to : 'A:@' + steps[steps.length - 1].id; // internet targets: one pill per stop they're answered from
    if (steps[steps.length - 1].id === tgt) steps[steps.length - 1].unknown.push(...unk);
    else steps.push({ id: tgt, routers: [], unknown: unk, anchor: r.to ? '' : r.anchor, at: steps[steps.length - 1].id });
    return steps;
  }
  const cityName = id => id.startsWith('C:') ? id.slice(2).split('|')[0] : '';
  function build(o) {
    const nodes = new Map(), siteOf = id => o.sites.find(s => s.id === id);
    const node = (id, info) => { if (!nodes.has(id)) nodes.set(id, { id, routes: new Set(), routers: new Map(), ...info }); return nodes.get(id); };
    const paths = [], changes = [];
    o.routes.forEach((r, ri) => {
      if (!siteOf(r.from)?.location || (r.to && !siteOf(r.to)?.location)) return;
      const steps = stepsOf(r, r.hops, o);
      for (const s of steps) {
        let n;
        if (s.id.startsWith('S:')) { const st = siteOf(s.id.slice(2)); n = node(s.id, { kind: 'site', site: st.id, lat: st.location[0], lon: st.location[1], label: o.siteLabel(st.id) }); }
        else if (s.id.startsWith('C:')) n = node(s.id, { kind: 'city', lat: s.g.lat, lon: s.g.lon, label: s.g.city, country: s.g.country || '' });
        else { n = node(s.id, { kind: 'anchor', anchors: new Set(), at: s.at }); n.anchors.add(s.anchor); n.label = [...n.anchors].sort().join(' · '); }
        n.routes.add(ri);
        for (const p of s.routers) {
          const x = n.routers.get(p.h.ip) || { ip: p.h.ip, name: p.h.name || '', rtt: Infinity, routes: new Set(), g: p.g };
          if (p.h.rtt) x.rtt = Math.min(x.rtt, p.h.rtt);
          x.routes.add(ri); n.routers.set(p.h.ip, x);
        }
      }
      paths[ri] = steps;
      // which cities the route ran through before its last change
      if (r.prev?.hops) {
        const names = st => st.filter(s => !s.id.startsWith('A:')).map(s => s.id.startsWith('S:') ? o.siteLabel(s.id.slice(2)) : cityName(s.id));
        // a change = the route runs through a city it didn't before (an earlier trace without any placed city –
        // cut short, or all routers unknown – says nothing)
        const prevSteps = stepsOf(r, r.prev.hops, o), cities = st => new Set(st.filter(s => s.id.startsWith('C:')).map(s => s.id));
        const nowC = cities(steps), wasC = cities(prevSteps);
        if (wasC.size && [...nowC].some(c => !wasC.has(c))) changes.push({ ri, now: names(steps), was: names(prevSteps), since: r.since, until: r.prev.last });
      }
    });
    // anchors sit beside the stop they are served from
    for (const n of nodes.values()) if (n.kind === 'anchor') { const at = nodes.get(n.at); n.lat = at?.lat; n.lon = at?.lon; }
    return { nodes, paths, changes };
  }

  // ---------- projection: equirectangular around the sites (longitude shrunk by cos(latitude)) ----------
  function frame(m, o) {
    const sites = [...m.nodes.values()].filter(n => n.kind === 'site');
    const c = { lat: sites.reduce((a, n) => a + n.lat, 0) / sites.length, lon: sites.reduce((a, n) => a + n.lon, 0) / sites.length };
    const cos = Math.cos(c.lat * Math.PI / 180);
    for (const n of m.nodes.values()) {
      n.far = n.lat != null && km(c, n) > FAR;
      if (n.far) { // pinned to the frame's edge, in its direction
        const k = FAR / km(c, n); n.mlat = c.lat + (n.lat - c.lat) * k; n.mlon = c.lon + (n.lon - c.lon) * k;
      } else { n.mlat = n.lat; n.mlon = n.lon; }
      n.mx = n.mlon * cos; n.my = -n.mlat;
    }
    const pts = [...m.nodes.values()].filter(n => n.mx != null && !Number.isNaN(n.mx));
    for (const n of pts) if (n.kind === 'city') {
      const near = Math.min(Infinity, ...pts.filter(q => blocks(n, q)).map(q => Math.hypot(q.mx - n.mx, q.my - n.my)));
      n.rm = Math.min(RING_MAX, near * RING_SHARE);
    }
    let x1 = Math.min(...pts.map(n => n.mx)), x2 = Math.max(...pts.map(n => n.mx)), y1 = Math.min(...pts.map(n => n.my)), y2 = Math.max(...pts.map(n => n.my));
    const pad = Math.max(0.6, (x2 - x1) * 0.08, (y2 - y1) * 0.08); x1 -= pad; x2 += pad; y1 -= pad; y2 += pad;
    return { cos, box: [x1, y1, x2, y2] };
  }
  let baseD = null, baseCos = null;
  function basemap(cos) { // all country rings as one path, in map units (drawn under a transform)
    if (baseD && baseCos === cos) return baseD;
    const B = window.NetmapBasemap; if (!B) return '';
    const arcs = B.arcs.map(a => { const p = []; let x = 0, y = 0; for (let i = 0; i < a.length; i += 2) { x += a[i]; y += a[i + 1]; p.push([x / 100, y / 100]); } return p; });
    let d = '';
    for (const poly of B.polys) for (const ring of poly) {
      const pts = [];
      for (const i of ring) { const a = i >= 0 ? arcs[i] : arcs[~i].slice().reverse(); pts.push(...(pts.length ? a.slice(1) : a)); }
      // rings cut at the 180° meridian (Russia's far east) jump from +180 to -180: keep going on the same side instead
      // of drawing a line back across the whole map
      let off = 0, prev = null;
      d += 'M' + pts.map(([lon, lat]) => { if (prev !== null) { const dl = lon + off - prev; if (dl > 180) off -= 360; else if (dl < -180) off += 360; }
        prev = lon + off; return (prev * cos).toFixed(3) + ',' + (-lat).toFixed(3); }).join('L') + 'Z';
    }
    baseD = d; baseCos = cos; return d;
  }

  // An open city's ring is part of the map: its radius is a share of the way to the nearest other city or site (map
  // units, n.rm), so it grows and shrinks with the zoom; below the size its routers need to be readable (px) the city
  // folds back into one stop.
  const minRing = n => 42 + n.routers.size * 3.2; // dots + room for their labels
  const RING_SHARE = 0.22, RING_MAX = 0.3; // of the gap to the nearest blocker; at most ~33 km (zoom in to open a city)
  // what an open ring must keep clear of: other cities and the sites – except a site right in that city (a VPS in its
  // data centre), which moves to the ring's edge instead
  const blocks = (n, q) => q !== n && (q.kind === 'city' || (q.kind === 'site' && km(n, q) > 30));

  // where each router of a city sits on its ring (angle per address), computed once per city and set of routers
  const ringMemo = new Map(), pillSide = new Map(); // pillSide: target pill id -> side chosen last time
  // The direction in which no route leaves a city (true map directions, so it doesn't change with the zoom): where
  // its internet-target bubble goes while the city is open. All else equal: up and to the right.
  const sideMemo = new Map();
  function freeSide(m, c) {
    const key = c.id + '|' + m.paths.length;
    if (sideMemo.has(key)) return sideMemo.get(key);
    const dirs = [];
    for (const sp of m.paths) { if (!sp) continue;
      sp.forEach((st, i) => { if (st.id !== c.id) return;
        for (const j of [i - 1, i + 1]) { const q = sp[j] && m.nodes.get(sp[j].id);
          if (q && q !== c && q.kind !== 'anchor' && q.mx != null) dirs.push(Math.atan2(q.my - c.my, q.mx - c.mx)); } }); }
    let best = -Math.PI / 4, bc = Infinity;
    for (let i = 0; i < 32; i++) { const a = -Math.PI + i * Math.PI / 16;
      const cost = dirs.reduce((t, d) => t + Math.max(0, Math.cos(a - d)) ** 4, 0) + 0.02 * Math.abs(Math.atan2(Math.sin(a + Math.PI / 4), Math.cos(a + Math.PI / 4)));
      if (cost < bc - 1e-9) { bc = cost; best = a; } }
    if (sideMemo.size > 200) sideMemo.clear();
    sideMemo.set(key, best);
    return best;
  }
  function ringAngles(m, n, rs) {
    const key = n.id + '|' + rs.map(x => x.ip).sort().join(',');
    if (ringMemo.has(key)) return ringMemo.get(key);
    // a router points toward the stop it links to: the city's first router of a route toward the stop before, its
    // last toward the stop after; routers in between have no outside link and sit beside their chain neighbours
    const idx = new Map(rs.map((x, i) => [x.ip, i])), vec = rs.map(() => [0, 0]), nb = rs.map(() => new Set());
    const toward = (k, q) => { if (!q || q === n || q.mx == null) return; const d = Math.hypot(q.mx - n.mx, q.my - n.my) || 1; vec[k][0] += (q.mx - n.mx) / d; vec[k][1] += (q.my - n.my) / d; };
    for (const sp of m.paths) { if (!sp) continue;
      sp.forEach((st, i) => { if (st.id !== n.id || !st.routers.length) return;
        const chain = st.routers.map(p => idx.get(p.h.ip)).filter(k => k != null);
        if (!chain.length) return;
        toward(chain[0], sp[i - 1] && m.nodes.get(sp[i - 1].id));
        toward(chain[chain.length - 1], sp[i + 1] && m.nodes.get(sp[i + 1].id));
        for (let j = 1; j < chain.length; j++) { nb[chain[j]].add(chain[j - 1]); nb[chain[j - 1]].add(chain[j]); } }); }
    // Slots evenly around the ring (turned by `off`); which router takes which slot: a router with an outside link
    // wants the slot facing the stop it links to (weighted by how many links), a router inside the chain only wants to
    // sit next to its chain neighbours (short inner lines). For a few turns of the ring: routers with links take the
    // free slot nearest their link (most links first), the rest fill in, then pairs are swapped while that gets
    // cheaper; the cheapest result wins. Deterministic, so the ring stays the same while zooming.
    const N = rs.length, step = 2 * Math.PI / N;
    const want = vec.map(([x, y]) => x || y ? Math.atan2(y, x) : null), wgt = vec.map(([x, y]) => Math.hypot(x, y));
    const adiff = (a, b) => Math.abs(((a - b) % (2 * Math.PI) + 3 * Math.PI) % (2 * Math.PI) - Math.PI);
    const edges = []; nb.forEach((set, a) => set.forEach(b => { if (a < b) edges.push([a, b]); }));
    const cost = (slot, off) => { let c = 0; // slot[k] = slot index of router k
      for (let k = 0; k < N; k++) if (want[k] !== null) c += wgt[k] * adiff(slot[k] * step + off, want[k]);
      for (const [a, b] of edges) c += 0.6 * 2 * Math.sin(adiff(slot[a] * step, slot[b] * step) / 2); // chord length
      return c; };
    const byWeight = rs.map((_, k) => k).sort((a, b) => wgt[b] - wgt[a] || rs[a].ip.localeCompare(rs[b].ip));
    let best = null, bc = Infinity, rot = 0;
    for (let t = 0; t < 12; t++) {
      const off = t * step / 12, slot = new Array(N).fill(-1), free = new Set(rs.map((_, j) => j));
      for (const k of byWeight) { if (want[k] === null) continue;
        let bj = -1, bd = Infinity; for (const j of free) { const d = adiff(j * step + off, want[k]); if (d < bd - 1e-9) { bd = d; bj = j; } }
        slot[k] = bj; free.delete(bj); }
      const rest = [...free].sort((x, y) => x - y); byWeight.filter(k => slot[k] < 0).forEach((k, i) => { slot[k] = rest[i]; });
      let c = cost(slot, off), better = true;
      while (better) { better = false;
        for (let a = 0; a < N; a++) for (let b = a + 1; b < N; b++) {
          [slot[a], slot[b]] = [slot[b], slot[a]]; const c2 = cost(slot, off);
          if (c2 < c - 1e-9) { c = c2; better = true; } else [slot[a], slot[b]] = [slot[b], slot[a]]; } }
      if (c < bc - 1e-9) { bc = c; best = slot.slice(); rot = off; }
    }
    const out = new Map(); rs.forEach((x, k) => out.set(x.ip, best[k] * step + rot));
    if (ringMemo.size > 200) ringMemo.clear();
    ringMemo.set(key, out);
    return out;
  }

  // a light latitude / longitude grid, finer as you zoom in (lines about 60–150 px apart), labelled at the edges
  function grid(st) {
    const { W, H, k, tx, ty } = st, cos = st.f.cos;
    const step = [20, 10, 5, 2, 1, 0.5, 0.2, 0.1, 0.05, 0.02, 0.01].find((d, i, a) => d * k * cos < 150 && (i === a.length - 1 || a[i + 1] * k * cos < 60)) || 0.01;
    const dec = step >= 1 ? 0 : step >= 0.1 ? 1 : 2, fmt = (v, p, n) => Math.abs(v).toFixed(dec) + '°' + (v >= 0 ? p : n);
    const lat0 = -(H - ty) / k, lat1 = ty / k, lon0 = -tx / k / cos, lon1 = (W - tx) / k / cos;
    let g = '<g class="ggrid">', t = '';
    for (let la = Math.ceil(lat0 / step) * step; la <= lat1; la += step) { const y = -la * k + ty;
      g += `<line x1="0" y1="${y.toFixed(1)}" x2="${W}" y2="${y.toFixed(1)}"/>`; t += `<text x="4" y="${(y - 3).toFixed(1)}">${fmt(la, 'N', 'S')}</text>`; }
    for (let lo = Math.ceil(lon0 / step) * step; lo <= lon1; lo += step) { const x = lo * cos * k + tx;
      g += `<line x1="${x.toFixed(1)}" y1="0" x2="${x.toFixed(1)}" y2="${H}"/>`; t += `<text x="${(x + 3).toFixed(1)}" y="${H - 5}">${fmt(lo, 'E', 'W')}</text>`; }
    return g + '</g><g class="ggridl">' + t + '</g>';
  }

  // ---------- one drawing at the current zoom ----------
  function render(svg, st) {
    const { m, o, W, H } = st, k = st.k, P = n => [n.mx * k + st.tx, n.my * k + st.ty], ring = n => (n.rm || 0) * k;
    const list = [...m.nodes.values()].filter(n => n.mx != null && !Number.isNaN(n.mx));
    for (const n of list) [n.x, n.y] = P(n);
    // markers apart (a site moves less than a city; a moved marker keeps a thread to its true place)
    const rad = n => n.kind === 'site' ? 8 : n.kind === 'anchor' ? 0 : 6 + Math.sqrt(n.routers.size) * 2;
    const pill = n => n.label.length * 3.4 + 9;
    for (const n of list) { n.x0 = n.x; n.y0 = n.y; }
    const movers = list.filter(n => n.kind !== 'anchor');
    for (let it = 0; it < 40; it++) for (let i = 0; i < movers.length; i++) for (let j = i + 1; j < movers.length; j++) {
      const a = movers[i], b = movers[j], need = rad(a) + rad(b) + 5;
      let dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy);
      if (d >= need) continue;
      if (d < 0.01) { dx = 1; dy = 0.3; d = Math.hypot(dx, dy); }
      const wa = a.kind === 'site' ? 0.25 : 1, wb = b.kind === 'site' ? 0.25 : 1, push = (need - d) / (wa + wb);
      a.x -= dx / d * push * wa; a.y -= dy / d * push * wa; b.x += dx / d * push * wb; b.y += dy / d * push * wb;
    }
    // which cities open into their routers: the ring must fit between it and its neighbours
    const open = new Set();
    for (const n of list) {
      if (n.kind !== 'city' || n.routers.size < 2) continue;
      if (ring(n) >= minRing(n)) open.add(n.id);
    }
    // what lies inside an open city's ring moves out to its edge
    for (const id of open) { const c = m.nodes.get(id), R = ring(c) + 22;
      for (const n of list) { if (n === c || n.kind === 'anchor') continue; let dx = n.x - c.x, dy = n.y - c.y, d = Math.hypot(dx, dy);
        if (d >= R) continue; if (d < 0.01) { dx = 0.7; dy = 0.7; d = 1; } n.x = c.x + dx / d * R; n.y = c.y + dy / d * R; } }
    // routers of an open city on its ring, each toward the stops it links to – the order comes from the true map
    // directions (they don't change with zoom) and is kept per city, so the ring never reshuffles while zooming
    const rpos = new Map();
    for (const id of open) {
      const n = m.nodes.get(id), rs = [...n.routers.values()], R = ring(n), angles = ringAngles(m, n, rs);
      rs.forEach(x => { const a = angles.get(x.ip); rpos.set(x.ip, { x: n.x + Math.cos(a) * R, y: n.y + Math.sin(a) * R, city: id, r: x }); });
    }
    // links at this zoom: node to node, or router to router inside / out of an open city
    const end = (s, first) => { if (!open.has(s.id) || !s.routers.length) return s.id; const r = first ? s.routers[0] : s.routers[s.routers.length - 1]; return 'R:' + r.h.ip; };
    const at = id => id.startsWith('R:') ? rpos.get(id.slice(2)) : m.nodes.get(id);
    const links = new Map();
    const add = (a, b, ri, src, unk, pair) => { if (a === b) return; const [p, q] = [a, b].sort(), key = p + '~' + q;
      const l = links.get(key) || links.set(key, { a: p, b: q, lanes: new Map(), routes: new Set(), pair }).get(key);
      const ln = l.lanes.get(src) || l.lanes.set(src, { routes: [], fwd: 0, back: 0, unk: 0 }).get(src);
      ln.routes.push(ri); if (a === p) ln.fwd++; else ln.back++; if (unk) ln.unk++; l.routes.add(ri); };
    m.paths.forEach((sp, ri) => { if (!sp) return; const src = o.routes[ri].from;
      sp.forEach((s, i) => {
        if (open.has(s.id)) for (let j = 1; j < s.routers.length; j++) add('R:' + s.routers[j - 1].h.ip, 'R:' + s.routers[j].h.ip, ri, src, false, s.id + '~' + s.id);
        if (!i) return;
        const p = sp[i - 1], pk = [p.id, s.id].sort().join('~');
        add(end(p, false), end(s, true), ri, src, s.unknown.length > 0, pk);
      }); });
    const pairRoutes = new Map(); for (const l of links.values()) { const s = pairRoutes.get(l.pair) || pairRoutes.set(l.pair, new Set()).get(l.pair); l.routes.forEach(r => s.add(r)); }
    // internet targets: a pill beside the router (or stop) its routes leave from, on the side with the fewest lines,
    // markers and other pills; at an open city it points out of the ring
    const segs = [], dots = [];
    for (const l of links.values()) { if (l.a.startsWith('A:') || l.b.startsWith('A:')) continue; const A = at(l.a), B = at(l.b); if (A && B) segs.push([A.x, A.y, B.x, B.y]); }
    for (const q of list) if (q.kind !== 'anchor') dots.push([q.x, q.y, open.has(q.id) ? 0 : rad(q)]);
    for (const p of rpos.values()) dots.push([p.x, p.y, 6]);
    const hitsRect = (x1, y1, x2, y2, rx1, ry1, rx2, ry2) => { // Liang–Barsky: does the segment touch the rectangle
      let t0 = 0, t1 = 1; const dx = x2 - x1, dy = y2 - y1;
      for (const [p, q] of [[-dx, x1 - rx1], [dx, rx2 - x1], [-dy, y1 - ry1], [dy, ry2 - y1]]) {
        if (p === 0) { if (q < 0) return false; continue; }
        const r = q / p; if (p < 0) { if (r > t1) return false; if (r > t0) t0 = r; } else { if (r < t0) return false; if (r < t1) t1 = r; } }
      return t1 > t0; };
    const pills = [];
    for (const n of list) if (n.kind === 'anchor') { const c = m.nodes.get(n.at); if (!c) continue;
      if (open.has(c.id)) { // just outside the ring, on the city's free side (fixed per city, so it glides with the zoom)
        const a = freeSide(m, c), w = pill(n), d = ring(c) + 30 + w * Math.abs(Math.cos(a));
        n.x = c.x + Math.cos(a) * d; n.y = c.y + Math.sin(a) * d; pills.push([n.x, n.y, w]); continue; }
      const from = [...links.values()].filter(l => l.a === n.id || l.b === n.id).map(l => at(l.a === n.id ? l.b : l.a)).filter(Boolean);
      const o = from.length ? { x: from.reduce((t, q) => t + q.x, 0) / from.length, y: from.reduce((t, q) => t + q.y, 0) / from.length } : c;
      const isOpen = open.has(c.id), w = pill(n), gap = isOpen ? 22 : rad(c) + 26, out = Math.atan2(o.y - c.y, o.x - c.x);
      let best = null; const costs = [];
      for (let i = 0; i < 16; i++) { const ang = -Math.PI + i * Math.PI / 8;
        const x = o.x + Math.cos(ang) * (gap + w * Math.abs(Math.cos(ang))), y = o.y + Math.sin(ang) * (gap + 6);
        const box = [x - w - 6, y - 15, x + w + 6, y + 15];
        let cost = segs.reduce((t, l) => t + (hitsRect(...l, ...box) ? 3 : 0), 0)
          + dots.reduce((t, [dx, dy, r]) => t + (dx + r > box[0] && dx - r < box[2] && dy + r > box[1] && dy - r < box[3] ? 2 : 0), 0)
          + pills.reduce((t, p) => t + (Math.abs(p[0] - x) < p[2] + w + 8 && Math.abs(p[1] - y) < 24 ? 3 : 0), 0);
        if (isOpen) { cost += 0.4 * Math.abs(((ang - out) % (2 * Math.PI) + 3 * Math.PI) % (2 * Math.PI) - Math.PI); // outward
          if (Math.hypot(x - c.x, y - c.y) < ring(c) + 6) cost += 2; } // not inside the ring
        else cost += 0.05 * Math.abs(ang + Math.PI / 4); // all else equal: up and right
        costs.push({ x, y, cost, i });
        if (!best || cost < best.cost - 1e-9) best = costs[i];
      }
      // stay on the side chosen before unless another is clearly better (else it flips back and forth while zooming)
      const prev = pillSide.get(n.id);
      if (prev != null && costs[prev].cost <= best.cost + 2.5) best = costs[prev];
      pillSide.set(n.id, best.i);
      n.x = best.x; n.y = best.y; pills.push([n.x, n.y, w]); }
    // ---- draw ----
    let s = `<g class="gbase" transform="matrix(${k} 0 0 ${k} ${st.tx} ${st.ty})"><path d="${basemap(st.f.cos)}"/></g>` + grid(st);
    for (const n of list) if (Math.hypot(n.x - n.x0, n.y - n.y0) > 4 && n.kind !== 'anchor') s += `<line class="gthread" x1="${n.x0.toFixed(1)}" y1="${n.y0.toFixed(1)}" x2="${n.x.toFixed(1)}" y2="${n.y.toFixed(1)}"/><circle class="gtrue" cx="${n.x0.toFixed(1)}" cy="${n.y0.toFixed(1)}" r="2"/>`;
    for (const id of open) { const n = m.nodes.get(id); s += `<circle class="gring" cx="${n.x.toFixed(1)}" cy="${n.y.toFixed(1)}" r="${ring(n) + 9}"/>`; }
    const srcOrder = x => o.order.indexOf(x);
    for (const l of [...links.values()].sort((p, q) => p.lanes.size - q.lanes.size)) {
      const A = at(l.a), B = at(l.b); if (!A || !B) continue;
      const dx = B.x - A.x, dy = B.y - A.y, L = Math.hypot(dx, dy) || 1, nx = -dy / L, ny = dx / L;
      const srcs = [...l.lanes.keys()].sort((p, q) => srcOrder(p) - srcOrder(q)), allR = [...pairRoutes.get(l.pair)].join(' ');
      const tip = [`${label(l.a)} ↔ ${label(l.b)}`, ...srcs.map(x => { const ln = l.lanes.get(x); return `${o.siteLabel(x)}: ${ln.routes.length} route${ln.routes.length > 1 ? 's' : ''}` + (ln.unk ? ` (${ln.unk} via routers of unknown place)` : ''); })].join('\n');
      s += `<path class="pn gedge" data-n="E:${esc(l.pair)}" data-r="${allR}" data-zoom="E:${esc(l.pair)}" d="M${A.x.toFixed(1)},${A.y.toFixed(1)}L${B.x.toFixed(1)},${B.y.toFixed(1)}"><title>${esc(tip)}\n(click to zoom in)</title></path>`;
      srcs.forEach((x, i) => {
        const ln = l.lanes.get(x), off = (i - (srcs.length - 1) / 2) * LANE, ox = nx * off, oy = ny * off, col = o.color[x] || 'var(--muted)';
        const x1 = A.x + ox, y1 = A.y + oy, x2 = B.x + ox, y2 = B.y + oy;
        s += `<path class="pe${ln.unk === ln.routes.length ? ' gunk' : ''}" data-r="${ln.routes.join(' ')}" d="M${x1.toFixed(1)},${y1.toFixed(1)}L${x2.toFixed(1)},${y2.toFixed(1)}" stroke="${col}" stroke-width="${Math.min(4, 1.6 + ln.routes.length * 0.5).toFixed(1)}"/>`;
        if (L > 56) { // direction: from a to b (fwd), back, or both
          const tri = (t, sd) => { const px = x1 + (x2 - x1) * t, py = y1 + (y2 - y1) * t, ux = dx / L * sd, uy = dy / L * sd, hw = 3.6;
            return `M${(px + ux * 5).toFixed(1)},${(py + uy * 5).toFixed(1)}L${(px - ux * 5 + uy * hw).toFixed(1)},${(py - uy * 5 - ux * hw).toFixed(1)}L${(px - ux * 5 - uy * hw).toFixed(1)},${(py - uy * 5 + ux * hw).toFixed(1)}Z`; };
          const t = 0.5 + (i - (srcs.length - 1) / 2) * Math.min(0.08, 14 / L);
          const d = ln.fwd && ln.back ? tri(t - 0.03, 1) + tri(t + 0.03, -1) : tri(t, ln.fwd ? 1 : -1);
          s += `<path class="pe pa" data-r="${ln.routes.join(' ')}" d="${d}" style="fill:${col};stroke:none"/>`;
        }
      });
    }
    // stops
    function label(id) { if (id.startsWith('R:')) { const r = rpos.get(id.slice(2)); return r ? short(r.r) : id.slice(2); } return m.nodes.get(id)?.label || id; }
    const routerTip = x => [x.name || x.ip, x.name ? x.ip : '', x.rtt < Infinity ? 'fastest answer ' + o.fmtMs(x.rtt) : '',
      x.g?.source ? 'placed by ' + ({ rule: 'its name (' + x.g.detail + ')', llm: 'a language model reading its name' + (x.g.confidence ? ', ' + x.g.confidence + ' confidence' : ''), override: 'the overlay (' + x.g.detail + ')', own: 'the site', between: 'its neighbours (both in this city)' }[x.g.source] || x.g.source) : ''].filter(Boolean).join('\n');
    // labels where they hide the fewest markers and other labels (sites first)
    const taken = [];
    for (const n of list) { const r = n.kind === 'anchor' ? pill(n) : open.has(n.id) ? 0 : rad(n); if (r) taken.push(n.kind === 'anchor' ? [n.x - r, n.y - 10, n.x + r, n.y + 10] : [n.x - r, n.y - r, n.x + r, n.y + r]); }
    for (const p of rpos.values()) taken.push([p.x - 5, p.y - 5, p.x + 5, p.y + 5]);
    const hit = q => taken.reduce((c, t) => c + (q[0] < t[2] && q[2] > t[0] && q[1] < t[3] && q[3] > t[1] ? 1 : 0), 0);
    const place = (n, text, big) => {
      const w = text.length * (big ? 7.3 : 6.6) + 4, h = big ? 15 : 14, r = rad(n) + 3;
      const c = [[n.x + r, n.y - h / 2, 'start'], [n.x - r - w, n.y - h / 2, 'end'], [n.x - w / 2, n.y - r - h, 'middle'], [n.x - w / 2, n.y + r, 'middle'],
        [n.x + r * 0.7, n.y - r * 0.7 - h, 'start'], [n.x - r * 0.7 - w, n.y - r * 0.7 - h, 'end'], [n.x + r * 0.7, n.y + r * 0.7, 'start'], [n.x - r * 0.7 - w, n.y + r * 0.7, 'end']];
      let best = null;
      c.forEach(([x, y, an], i) => { const q = [x, y, x + w, y + h], cost = hit(q) * 10 + i * 0.1; if (!best || cost < best.cost) best = { q, an, cost }; });
      taken.push(best.q);
      const tx = best.an === 'start' ? best.q[0] + 1 : best.an === 'end' ? best.q[2] - 1 : (best.q[0] + best.q[2]) / 2;
      return `<text class="gcl${big ? ' big' : ''}" x="${tx.toFixed(1)}" y="${(best.q[1] + h - 3.5).toFixed(1)}" text-anchor="${best.an}">${esc(text)}</text>`;
    };
    const order = [...list].sort((p, q) => (p.kind === 'site' ? 0 : 1) - (q.kind === 'site' ? 0 : 1) || q.routers.size - p.routers.size);
    for (const n of order) {
      const r = [...n.routes].join(' ');
      if (n.kind === 'site') {
        s += `<g class="pn gsite" data-n="S:${esc(n.site)}" data-r="${r}" data-href="#site=${esc(n.site)}"><rect x="${(n.x - 7).toFixed(1)}" y="${(n.y - 7).toFixed(1)}" width="14" height="14" rx="3"/>${place(n, n.label, true)}<title>${esc(n.label)} (click to keep its routes highlighted)</title></g>`;
      } else if (n.kind === 'anchor') {
        const w = pill(n);
        s += `<g class="pn ganchor" data-n="${esc(n.id)}" data-r="${r}"><rect x="${(n.x - w).toFixed(1)}" y="${(n.y - 10).toFixed(1)}" width="${(2 * w).toFixed(1)}" height="20" rx="10"/><text x="${n.x.toFixed(1)}" y="${(n.y + 4).toFixed(1)}" text-anchor="middle">${esc(n.label)}</text><title>${esc(n.label)} (internet target, answered from near ${esc(label(n.at))})</title></g>`;
      } else if (open.has(n.id)) {
        s += `<g class="pn gcity open" data-n="${esc(n.id)}" data-r="${r}"><text class="gcl big" x="${n.x.toFixed(1)}" y="${(n.y - ring(n) - 14).toFixed(1)}" text-anchor="middle">${esc(n.label)}${n.far ? ' (far)' : ''}</text><title>${esc(n.label)}: ${n.routers.size} routers</title></g>`;
      } else {
        const rr = rad(n), rs = [...n.routers.values()];
        const tip = `${n.label}${n.country ? ', ' + n.country : ''}${n.far ? ' (far away – drawn at the edge)' : ''}\n${rs.length} router${rs.length > 1 ? 's' : ''}: ` + rs.slice(0, 10).map(short).join(', ') + (rs.length > 10 ? ' …' : '') + `\non ${n.routes.size} route${n.routes.size > 1 ? 's' : ''}` + (rs.length > 1 ? '\n(click to zoom in and see its routers)' : '');
        s += `<g class="pn gcity" data-n="${esc(n.id)}" data-r="${r}"${rs.length > 1 ? ` data-zoom="${esc(n.id)}"` : ''}><circle cx="${n.x.toFixed(1)}" cy="${n.y.toFixed(1)}" r="${rr.toFixed(1)}"/>` +
          (rs.length > 1 ? `<text class="gcn" x="${n.x.toFixed(1)}" y="${(n.y + 3.5).toFixed(1)}" text-anchor="middle">${rs.length}</text>` : '') +
          place(n, n.label + (n.far ? ' →' : ''), false) + `<title>${esc(tip)}</title></g>`;
      }
    }
    for (const [ip, p] of rpos) {
      const x = p.r, n = m.nodes.get(p.city), ang = Math.atan2(p.y - n.y, p.x - n.x), right = Math.cos(ang) >= 0;
      const lx = p.x + Math.cos(ang) * 9, ly = p.y + Math.sin(ang) * 9 + 3.5;
      s += `<g class="pn grouter" data-n="R:${esc(ip)}" data-r="${[...x.routes].join(' ')}"><circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="4.5"/>` +
        `<text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" text-anchor="${right ? 'start' : 'end'}">${esc(short(x))}${x.rtt < Infinity ? ' · ' + esc(o.fmtMs(x.rtt)) : ''}</text><title>${esc(routerTip(x))}</title></g>`;
    }
    svg.innerHTML = s;
  }

  // ---------- view: fit, zoom, pan (the drawing is redrawn at every zoom) ----------
  const ST = {};
  function size(svg) { const w = Math.max(320, svg.parentElement.clientWidth || 860); return [w, Math.round(w * 0.66)]; }
  function fit(st) {
    const [x1, y1, x2, y2] = st.f.box, k = Math.min((st.W - 80) / (x2 - x1), (st.H - 60) / (y2 - y1));
    return { k, tx: st.W / 2 - (x1 + x2) / 2 * k, ty: st.H / 2 - (y1 + y2) / 2 * k };
  }
  let frameReq = 0;
  function redraw(svg) { if (frameReq) return; frameReq = requestAnimationFrame(() => { frameReq = 0; const st = svg.__geo; if (!st || !svg.classList.contains('geo')) return; render(svg, st); st.o.after?.(svg); }); }
  const MAXZ = 150, MINZ = 0.2; // deepest / widest zoom, times the whole-map view (0.2 ≈ the embedded outlines of Europe)
  const clampK = (st, k) => { const f = fit(st); return Math.max(f.k * MINZ, Math.min(f.k * MAXZ, k)); };
  function setView(svg, v) {
    // clamp the zoom around the view's centre (clamping k alone would move the view far away)
    const st = svg.__geo, f = fit(st), k = clampK(st, v.k);
    const cx = (st.W / 2 - v.tx) / v.k, cy = (st.H / 2 - v.ty) / v.k;
    st.k = k; st.tx = st.W / 2 - cx * k; st.ty = st.H / 2 - cy * k; ST.view = { k: k / f.k, cx: (st.W / 2 - st.tx) / k, cy: (st.H / 2 - st.ty) / k };
    svg.classList.toggle('pzoomed', k > f.k * 1.02);
    redraw(svg);
  }
  function animate(svg, to) {
    const st = svg.__geo, from = { k: st.k, tx: st.tx, ty: st.ty }, t0 = performance.now(), D = 380;
    // zoom around the fixed point both views share (log-scale k, so the motion feels even)
    const step = now => { const u = Math.min(1, (now - t0) / D), e = u < 0.5 ? 2 * u * u : 1 - (-2 * u + 2) ** 2 / 2;
      const k = from.k * Math.pow(to.k / from.k, e), cx0 = (st.W / 2 - from.tx) / from.k, cy0 = (st.H / 2 - from.ty) / from.k, cx1 = (st.W / 2 - to.tx) / to.k, cy1 = (st.H / 2 - to.ty) / to.k;
      const cx = cx0 + (cx1 - cx0) * e, cy = cy0 + (cy1 - cy0) * e;
      setView(svg, { k, tx: st.W / 2 - cx * k, ty: st.H / 2 - cy * k });
      if (u < 1) requestAnimationFrame(step); };
    requestAnimationFrame(step);
  }
  // zoom so a city opens (its ring fits before its nearest neighbour) or a bundle fills the view
  function zoomTo(svg, id) {
    const st = svg.__geo, m = st.m, f = fit(st);
    if (id.startsWith('C:')) {
      const n = m.nodes.get(id); if (!n) return;
      // just deep enough that its ring opens (with some room); already open: only centre it
      let k = n.rm ? minRing(n) / n.rm * 1.3 : st.k * 2;
      if (k <= st.k * 1.05) k = st.k;
      k = Math.min(k, f.k * MAXZ);
      animate(svg, { k, tx: st.W / 2 - n.mx * k, ty: st.H / 2 - n.my * k });
    } else if (id.startsWith('E:')) {
      const [a, b] = id.slice(2).split('~').map(x => m.nodes.get(x)); if (!a || !b) return;
      if (a === b) return zoomTo(svg, a.id);
      if (a.kind === 'anchor' || b.kind === 'anchor') { const c = a.kind === 'anchor' ? b : a; return c.kind === 'city' ? zoomTo(svg, c.id) : undefined; } // a target sits on its stop
      // both ends in view, the bundle filling about half of it
      // (two stops a few km apart – a VPS beside its city – would mean a huge zoom: at most 12 × the whole map)
      const w = Math.abs(a.mx - b.mx), h = Math.abs(a.my - b.my), k = Math.min(f.k * 12, Math.max(f.k, Math.min((st.W * 0.55) / (w || 0.01), (st.H * 0.55) / (h || 0.01))));
      animate(svg, { k, tx: st.W / 2 - (a.mx + b.mx) / 2 * k, ty: st.H / 2 - (a.my + b.my) / 2 * k });
    }
  }
  function setup(svg) {
    const toSvg = (cx, cy) => { const r = svg.getBoundingClientRect(), st = svg.__geo; return [(cx - r.left) * st.W / r.width, (cy - r.top) * st.H / r.height]; };
    // zoom about the pointer; the limit is applied first, so at the limit nothing moves
    const zoomAt = (cx, cy, f) => { const st = svg.__geo, [px, py] = toSvg(cx, cy), k = clampK(st, st.k * f);
      if (Math.abs(k - st.k) < st.k * 1e-6) return;
      setView(svg, { k, tx: px - (px - st.tx) * k / st.k, ty: py - (py - st.ty) * k / st.k }); };
    const panBy = (dx, dy) => { const st = svg.__geo, r = svg.getBoundingClientRect(); setView(svg, { k: st.k, tx: st.tx + dx * st.W / r.width, ty: st.ty + dy * st.H / r.height }); };
    // scroll (or pinch) zooms at the pointer, Shift + scroll moves the map, drag moves it too
    svg.addEventListener('wheel', e => {
      if (!svg.classList.contains('geo')) return;
      e.preventDefault();
      if (e.shiftKey) { panBy(-e.deltaX, -e.deltaY); return; }
      const d = e.deltaMode === 1 ? e.deltaY * 33 : e.deltaY; // lines → px (Firefox)
      zoomAt(e.clientX, e.clientY, Math.exp(-Math.max(-60, Math.min(60, d)) * (e.ctrlKey ? 0.012 : 0.004)));
    }, { passive: false });
    const pts = new Map(); let start = null, moved = false;
    svg.addEventListener('pointerdown', e => { if (!svg.classList.contains('geo') || e.button) return; pts.set(e.pointerId, [e.clientX, e.clientY]); moved = false; start = pts.size === 2 ? { pinch: [...pts.values()] } : { at: [e.clientX, e.clientY] }; });
    svg.addEventListener('pointermove', e => {
      if (!pts.has(e.pointerId)) return;
      const prev = pts.get(e.pointerId); pts.set(e.pointerId, [e.clientX, e.clientY]);
      if (pts.size === 2) { const [a, b] = [...pts.values()], [a0, b0] = start.pinch || [a, b], d0 = Math.hypot(a0[0] - b0[0], a0[1] - b0[1]), d = Math.hypot(a[0] - b[0], a[1] - b[1]);
        if (d0 > 0 && d > 0) zoomAt((a[0] + b[0]) / 2, (a[1] + b[1]) / 2, d / d0); start.pinch = [a, b]; moved = true; return; }
      if (!moved && Math.hypot(e.clientX - start.at[0], e.clientY - start.at[1]) < 5) return;
      if (!moved) { moved = true; try { svg.setPointerCapture(e.pointerId); } catch (err) { } svg.classList.add('pdrag'); }
      panBy(e.clientX - prev[0], e.clientY - prev[1]);
    });
    const up = e => { pts.delete(e.pointerId); if (!pts.size) svg.classList.remove('pdrag'); };
    svg.addEventListener('pointerup', up); svg.addEventListener('pointercancel', up);
    svg.addEventListener('click', e => { if (moved && svg.classList.contains('geo')) { e.stopImmediatePropagation(); e.preventDefault(); moved = false; } }, true);
    // a click on a city or bundle zooms to it (sites.js pins it as well)
    svg.addEventListener('click', e => { if (!svg.classList.contains('geo')) return; const z = e.target.closest('[data-zoom]'); if (z) zoomTo(svg, z.dataset.zoom); });
    const bar = document.createElement('div');
    bar.className = 'gzoom';
    bar.innerHTML = '<button data-z="in" title="Zoom in (or scroll / pinch; Shift + scroll moves)">+</button><button data-z="out" title="Zoom out">−</button><button data-z="fit" title="Whole map">fit</button>';
    bar.addEventListener('click', e => { const z = e.target.closest('[data-z]')?.dataset.z; if (!z) return; const r = svg.getBoundingClientRect();
      if (z === 'fit') animate(svg, fit(svg.__geo)); else zoomAt(r.left + r.width / 2, r.top + r.height / 2, z === 'in' ? 1.6 : 1 / 1.6); });
    svg.parentElement.appendChild(bar);
    new ResizeObserver(() => { const st = svg.__geo; if (!st || !svg.classList.contains('geo')) return; const [W, H] = size(svg); if (W === st.W) return;
      const f = W / st.W; st.W = W; st.H = H; svg.setAttribute('viewBox', `0 0 ${W} ${H}`); setView(svg, { k: st.k * f, tx: st.tx * f, ty: st.ty * f }); }).observe(svg.parentElement);
    return true;
  }

  // ---------- the list under the map: routes whose cities changed, routers placed nowhere, the model ----------
  function info(m, o) {
    const ago = t => { const s = (Date.now() - Date.parse(t)) / 1000; return s < 5400 ? Math.round(s / 60) + ' min' : s < 172800 ? Math.round(s / 3600) + ' h' : Math.round(s / 86400) + ' d'; };
    let h = '';
    if (m.changes.length) {
      h += `<div class="gi-h">Routes through other cities than before</div>`;
      for (const c of m.changes.sort((a, b) => Date.parse(b.since) - Date.parse(a.since))) { const r = o.routes[c.ri];
        h += `<div class="gi-row" data-r="${c.ri}"><i class="sw" style="background:${o.color[r.from] || 'var(--muted)'}"></i><b>${esc(r.probe)} → ${esc(r.anchor || o.siteLabel(r.to))}</b> since ${esc(ago(c.since))}: ${esc(c.now.join(' → '))} <span class="muted">· before: ${esc(c.was.join(' → '))}</span></div>`; }
    }
    const hops = Object.entries(o.geo.hops || {}), rej = hops.filter(([, g]) => g.claimed), nowhere = hops.filter(([, g]) => !g.city && !g.claimed && g.name);
    const by = {}; for (const [, g] of hops) if (g.source) by[g.source] = (by[g.source] || 0) + 1;
    const src = Object.entries(by).map(([k, n]) => `${n} ${({ rule: 'by name', llm: 'by language model', override: 'by overlay', own: 'the sites\' own addresses' }[k] || k)}`).join(' · ');
    h += `<div class="gi-h">Placed routers</div><div class="gi-row muted">${hops.filter(([, g]) => g.city).length} of ${hops.length} addresses placed (${esc(src || 'none')}); unnamed routers between two of one city count as that city; the rest run along the lines (dashed: only via routers of unknown place).</div>`;
    for (const [ip, g] of rej) h += `<div class="gi-row">⚠️ ${esc(g.name || ip)}: its name says ${esc(g.claimed.city)}, but it ${esc(g.why.replace(/^answers /, 'answers '))} – left unplaced.</div>`;
    if (nowhere.length) h += `<div class="gi-row muted">No place: ${nowhere.slice(0, 12).map(([ip, g]) => esc(g.name)).join(', ')}${nowhere.length > 12 ? ' …' : ''}</div>`;
    const llm = o.geo.llm || [];
    if (llm.length || o.geo.waiting) h += `<div class="gi-row muted">Language model: ${llm.map(b => `${esc(b.name)} ${b.ready ? 'ready' : '(' + esc(b.note || 'not ready') + ')'}`).join(', ') || 'none configured'}${o.geo.waiting ? ` · ${o.geo.waiting} name${o.geo.waiting > 1 ? 's' : ''} waiting` : ''}${o.geo.last_error ? ' · last error: ' + esc(o.geo.last_error) : ''}</div>`;
    return h;
  }

  window.NetmapGeo = {
    // draw(svg, {routes, geo, sites: [{id, location, ranges}], order, color, siteLabel, fmtMs, after, info: element})
    draw(svg, o) {
      svg.classList.remove('paths', 'pzoomed', 'pdrag');
      svg.classList.add('geo');
      svg.__geoSetup ||= setup(svg);
      const m = build(o);
      if (![...m.nodes.values()].some(n => n.kind === 'site')) { svg.innerHTML = ''; if (o.info) o.info.innerHTML = '<div class="gi-row muted">No routes yet, or the sites have no location in the overlay.</div>'; return; }
      const f = frame(m, o), [W, H] = size(svg), old = svg.__geo;
      const st = svg.__geo = { m, o, f, W, H, k: 1, tx: 0, ty: 0 };
      svg.setAttribute('viewBox', `0 0 ${W} ${H}`); svg.style.aspectRatio = `${W} / ${H}`;
      const fv = fit(st);
      if (ST.view) { const k = fv.k * ST.view.k; setView(svg, { k, tx: W / 2 - ST.view.cx * k, ty: H / 2 - ST.view.cy * k }); } // keep the view across reloads
      else setView(svg, fv);
      if (o.info) o.info.innerHTML = info(m, o);
      void old;
    },
    leave(svg) { svg.classList.remove('geo'); },
  };
})();

// metro.js – the route map of the Sites view (Routes / Hops): the probes' traceroutes as one graph laid out like a
// transit map. Every site, network (Routes) or router (Hops) and internet target appears once; a site's own first hop
// sits beside it; routes are coloured lanes per start site, side by side on shared links.
//
// Layout: sites at their real coordinates (overlay `location`, true proportions; without one they go on a ring),
// internet targets in a column on the right. Everything else on a grid with lines only horizontal, vertical or at 45°
// (with one bend, at either end or in the middle – the search picks), placed by a seeded simulated annealing plus hill
// climb over a cost: a line through a site or target box it doesn't end in (practically forbidden), crossings (also on
// bends, more near a bend or station), lines through stops, links sharing a track, uneven lengths, overlapping labels, first hops
// away from their site (after Stott & Rodgers' multi-criteria metro-map layout). The result is cached per graph, and a
// changed graph starts from the previous positions, so the map stays put.
//
// Bridges: where links cross without meeting, a deck in the card colour between two rails follows the upper link;
// links are painted in a fixed order and each deck right after the last line passing under it, so every lower line
// ends exactly at the rails, at any angle. Crossings close together share one bridge.
//
// Arrows show which way each lane's routes run (both ways: a double arrow), clear of stops, labels and bridges, and
// staggered along a bundle. The map pans and zooms inside its own box (pinch / ctrl + scroll, drag, buttons).
(function () {
  'use strict';
  const G = 40, LANE = 4.5, RAIL = 2.5;
  // the canvas grows with the number of stops (Hops has every router), so the grid never gets crowded
  const sizeOf = g => { const n = [...g.nodes.values()].filter(x => x.kind !== 'site' && x.kind !== 'anchor').length, f = Math.max(1, Math.sqrt(n / 30)); return [Math.round(1300 * f / G) * G, Math.round(880 * f / G) * G, f]; };
  const COST = { cross: 600, len: 10, geo: 0.4, site: 100000 }; // site: a line through a site or target box it doesn't end in – practically never
  // a pause that lets the page react without the timer throttling browsers apply (background tabs: up to 1 s per timer)
  const chan = new MessageChannel(), waiting = [];
  chan.port1.onmessage = () => waiting.shift()?.();
  const nextTask = () => new Promise(r => { waiting.push(r); chan.port2.postMessage(0); });
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

  // ---------- graph ----------
  // routes: [{from, to, anchor, probe, reached}], seqs: per route [{key, label, hops}] (without the target)
  function buildGraph(routes, seqs, sites) {
    const nodes = new Map(), edges = new Map(), paths = [];
    const node = (id, info) => { if (!nodes.has(id)) nodes.set(id, { id, rtt: Infinity, routes: new Set(), ips: new Set(), outIps: new Set(), names: new Set(), ...info }); return nodes.get(id); };
    const siteIds = new Set(sites.map(s => s.id));
    const first = {};
    routes.forEach((r, ri) => { if (seqs[ri].length) (first[r.from] ||= new Set()).add(seqs[ri][0].key); });
    routes.forEach((r, ri) => {
      if (!siteIds.has(r.from) || (r.to && !siteIds.has(r.to))) return;
      const seq = seqs[ri], ids = ['S:' + r.from];
      node('S:' + r.from, { kind: 'site', site: r.from });
      seq.forEach((e, i) => {
        // a site's own first hop is one node beside it; routes arriving on the same network come in through it
        const acc = i === 0 ? r.from : r.to && i >= seq.length - 2 && first[r.to]?.has(e.key) ? r.to : null;
        const id = acc ? acc + '|' + e.key : e.key;
        const n = node(id, { kind: acc ? 'access' : 'transit', site: acc, label: e.label });
        for (const h of e.hops) { n.ips.add(h.ip); if (h.name) n.names.add(h.name); if (h.rtt) n.rtt = Math.min(n.rtt, h.rtt); }
        if (i === 0 && e.hops[0]) n.outIps.add(e.hops[0].ip);
        if (ids[ids.length - 1] !== id && !ids.includes(id)) ids.push(id); // a loop in a trace: keep the first visit
      });
      const tgt = r.to ? 'S:' + r.to : 'A:' + r.anchor;
      node(tgt, r.to ? { kind: 'site', site: r.to } : { kind: 'anchor', label: r.anchor });
      ids.push(tgt);
      paths[ri] = ids;
      ids.forEach(id => nodes.get(id).routes.add(ri));
      for (let i = 1; i < ids.length; i++) {
        const [a, b] = [ids[i - 1], ids[i]].sort(), k = a + '~' + b;
        const e = edges.get(k) || { a, b, srcs: new Map(), routes: new Set() };
        e.srcs.set(r.from, (e.srcs.get(r.from) || 0) + 1); e.routes.add(ri); edges.set(k, e);
      }
    });
    // two nodes with one name (e.g. two sites' first routers in one provider network) and first hops: show the router
    const count = {};
    for (const n of nodes.values()) if (n.label && n.kind !== 'anchor') count[n.label] = (count[n.label] || 0) + 1;
    for (const n of nodes.values()) if ((n.kind === 'access' || count[n.label] > 1) && n.ips.size && !n.ips.has(n.label)) {
      const ips = [...new Set([...n.outIps, ...n.ips])]; n.sub = ips[0] + (ips.length > 1 ? ' +' + (ips.length - 1) : ''); }
    return { nodes, E: [...edges.values()], paths };
  }

  // ---------- geometry helpers ----------
  const pathD = pts => 'M' + pts.map(q => q[0].toFixed(1) + ',' + q[1].toFixed(1)).join(' L');
  // a link: straight if horizontal, vertical or 45°; else shape 0 = straight – diagonal – straight, 1 = the diagonal
  // at a's end, 2 = the diagonal at b's end (the search picks the shape, e.g. to pass beside a box instead of through it)
  function octiRoute(a, b, shape = 0) {
    const dx = b.x - a.x, dy = b.y - a.y, ax = Math.abs(dx), ay = Math.abs(dy);
    if (ax < 1 || ay < 1 || Math.abs(ax - ay) < 1) return [[a.x, a.y], [b.x, b.y]];
    const sx = Math.sign(dx), sy = Math.sign(dy), m = Math.min(ax, ay);
    if (shape === 1) return [[a.x, a.y], [a.x + sx * m, a.y + sy * m], [b.x, b.y]];
    if (shape === 2) return [[a.x, a.y], [b.x - sx * m, b.y - sy * m], [b.x, b.y]];
    if (ax > ay) { const r = (ax - ay) / 2; return [[a.x, a.y], [a.x + sx * r, a.y], [b.x - sx * r, b.y], [b.x, b.y]]; }
    const r = (ay - ax) / 2; return [[a.x, a.y], [a.x, a.y + sy * r], [b.x, b.y - sy * r], [b.x, b.y]];
  }
  const octiLen = (a, b) => { const ax = Math.abs(b.x - a.x), ay = Math.abs(b.y - a.y); return Math.max(ax, ay) + (Math.SQRT2 - 1) * Math.min(ax, ay); };
  function offsetLine(pts, o) { // the polyline moved sideways by o (mitred corners)
    if (!o) return pts;
    const n = []; for (let i = 1; i < pts.length; i++) { const dx = pts[i][0] - pts[i - 1][0], dy = pts[i][1] - pts[i - 1][1], d = Math.hypot(dx, dy) || 1; n.push([-dy / d, dx / d]); }
    return pts.map((p, i) => {
      const a = n[Math.max(0, i - 1)], b = n[Math.min(n.length - 1, i)];
      let mx = a[0] + b[0], my = a[1] + b[1]; const ml = Math.hypot(mx, my) || 1; mx /= ml; my /= ml;
      const k = 1 / Math.max(0.5, mx * b[0] + my * b[1]);
      return [p[0] + mx * o * k, p[1] + my * o * k];
    });
  }
  function segPoint(p1, p2, p3, p4, eps = 0) { // where two segments cross (their ends included with eps), or null
    const d = (p2[0] - p1[0]) * (p4[1] - p3[1]) - (p2[1] - p1[1]) * (p4[0] - p3[0]);
    if (Math.abs(d) < 1e-9) return null;
    const u = ((p3[0] - p1[0]) * (p4[1] - p3[1]) - (p3[1] - p1[1]) * (p4[0] - p3[0])) / d;
    const v = ((p3[0] - p1[0]) * (p2[1] - p1[1]) - (p3[1] - p1[1]) * (p2[0] - p1[0])) / d;
    return u >= -eps && u <= 1 + eps && v >= -eps && v <= 1 + eps ? [p1[0] + u * (p2[0] - p1[0]), p1[1] + u * (p2[1] - p1[1])] : null;
  }
  function distSeg(px, py, a, b) {
    const vx = b[0] - a[0], vy = b[1] - a[1], L2 = vx * vx + vy * vy || 1;
    const u = Math.max(0, Math.min(1, ((px - a[0]) * vx + (py - a[1]) * vy) / L2));
    return Math.hypot(px - a[0] - u * vx, py - a[1] - u * vy);
  }
  function segRect(a, b, x1, y1, x2, y2) { // Liang–Barsky: does the segment touch the rectangle
    let t0 = 0, t1 = 1; const dx = b[0] - a[0], dy = b[1] - a[1];
    for (const [p, q] of [[-dx, a[0] - x1], [dx, x2 - a[0]], [-dy, a[1] - y1], [dy, y2 - a[1]]]) {
      if (p === 0) { if (q < 0) return false; continue; }
      const r = q / p; if (p < 0) { if (r > t1) return false; if (r > t0) t0 = r; } else { if (r < t0) return false; if (r < t1) t1 = r; }
    }
    return t1 - t0 > 0.02;
  }
  function overlapLen(s1, s2) { // how long two nearly parallel segments run within 12 px of each other
    const [a, b] = s1, [c, d] = s2;
    const vx = b[0] - a[0], vy = b[1] - a[1], L = Math.hypot(vx, vy); if (L < 1) return 0;
    const wx = d[0] - c[0], wy = d[1] - c[1], M = Math.hypot(wx, wy); if (M < 1) return 0;
    if (Math.abs(vx * wy - vy * wx) / (L * M) > 0.05) return 0;
    const ux = vx / L, uy = vy / L;
    if (Math.abs((c[0] - a[0]) * -uy + (c[1] - a[1]) * ux) > 12) return 0;
    const t1 = (c[0] - a[0]) * ux + (c[1] - a[1]) * uy, t2 = (d[0] - a[0]) * ux + (d[1] - a[1]) * uy;
    return Math.max(0, Math.min(L, Math.max(t1, t2)) - Math.max(0, Math.min(t1, t2)));
  }
  const polyLen = pts => { let L = 0; for (let i = 1; i < pts.length; i++) L += Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]); return L; };
  function pointAt(pts, s) {
    let acc = 0;
    for (let i = 1; i < pts.length; i++) {
      const l = Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]);
      if (acc + l >= s || i === pts.length - 1) { const u = Math.max(0, Math.min(1, (s - acc) / (l || 1)));
        return { p: [pts[i - 1][0] + (pts[i][0] - pts[i - 1][0]) * u, pts[i - 1][1] + (pts[i][1] - pts[i - 1][1]) * u], i }; }
      acc += l;
    }
    return { p: pts[0], i: 1 };
  }
  function tangentAt(pts, s) { const { i } = pointAt(pts, s); const dx = pts[i][0] - pts[i - 1][0], dy = pts[i][1] - pts[i - 1][1], d = Math.hypot(dx, dy) || 1; return [dx / d, dy / d]; }
  function subPoly(pts, a, b) { const L = polyLen(pts); a = Math.max(0, a); b = Math.min(L, b); if (b <= a) return []; const A = pointAt(pts, a), B = pointAt(pts, b); return [A.p, ...pts.slice(A.i, B.i), B.p]; }
  function projectS(pts, p) {
    let best = Infinity, bs = 0, acc = 0;
    for (let i = 1; i < pts.length; i++) {
      const a = pts[i - 1], b = pts[i], vx = b[0] - a[0], vy = b[1] - a[1], l = Math.hypot(vx, vy) || 1;
      const u = Math.max(0, Math.min(1, ((p[0] - a[0]) * vx + (p[1] - a[1]) * vy) / (l * l)));
      const d = Math.hypot(p[0] - a[0] - u * vx, p[1] - a[1] - u * vy);
      if (d < best) { best = d; bs = acc + u * l; }
      acc += l;
    }
    return bs;
  }
  function polyHits(A, B) { // crossings of polyline A with polyline B, with their arc length on B
    const out = []; let accB = 0;
    for (let j = 1; j < B.length; j++) {
      const lb = Math.hypot(B[j][0] - B[j - 1][0], B[j][1] - B[j - 1][1]);
      for (let i = 1; i < A.length; i++) { const X = segPoint(A[i - 1], A[i], B[j - 1], B[j], 0.002); if (X) out.push({ p: X, s: accB + Math.hypot(X[0] - B[j - 1][0], X[1] - B[j - 1][1]) }); }
      accB += lb;
    }
    return out;
  }
  function segBox(x1, y1, x2, y2, rx1, ry1, rx2, ry2) { // does the segment pass through the rectangle (sampled)
    for (let t = 0.08; t < 0.93; t += 0.06) { const x = x1 + (x2 - x1) * t, y = y1 + (y2 - y1) * t; if (x > rx1 && x < rx2 && y > ry1 && y < ry2) return true; }
    return false;
  }

  // ---------- layout ----------
  const box = n => n.kind === 'site' ? { w: 150, h: 50 } : n.kind === 'anchor' ? { w: 110, h: 50 } : { w: Math.max(60, (n.label || '').length * 7.2), h: 44 };
  // sites at their coordinates (equirectangular, longitude shrunk by cos(latitude), true proportions), scaled into
  // the left part of the canvas; sites without coordinates on a ring around them; internet targets a column right
  function placeFixed(g, sites) {
    const { W, H } = g, list = [...g.nodes.values()];
    const sNodes = list.filter(n => n.kind === 'site'), withLoc = sNodes.filter(n => sites.find(s => s.id === n.site)?.location?.length === 2);
    const loc = n => sites.find(s => s.id === n.site).location;
    if (withLoc.length) {
      const lat0 = withLoc.reduce((a, n) => a + loc(n)[0], 0) / withLoc.length * Math.PI / 180;
      const pp = withLoc.map(n => [loc(n)[1] * Math.cos(lat0), -loc(n)[0]]);
      const minX = Math.min(...pp.map(q => q[0])), maxX = Math.max(...pp.map(q => q[0])), minY = Math.min(...pp.map(q => q[1])), maxY = Math.max(...pp.map(q => q[1]));
      const sc = Math.min((H - 200) / (maxY - minY || 1), (W * 0.42) / (maxX - minX || 1));
      const offX = W * 0.36 - (minX + maxX) / 2 * sc, offY = H / 2 - (minY + maxY) / 2 * sc;
      withLoc.forEach((n, i) => { n.x = pp[i][0] * sc + offX; n.y = pp[i][1] * sc + offY; });
    }
    const rest = sNodes.filter(n => !withLoc.includes(n));
    rest.forEach((n, i) => { const a = -Math.PI / 2 + (i + 0.5) * 2 * Math.PI / rest.length; n.x = W * 0.36 + Math.cos(a) * W * 0.28; n.y = H / 2 + Math.sin(a) * H * 0.38; });
    const anchors = list.filter(n => n.kind === 'anchor').sort((a, b) => a.label.localeCompare(b.label));
    anchors.forEach((n, i) => { n.x = W - 110; n.y = H / 2 + (i - (anchors.length - 1) / 2) * Math.min(200, (H - 120) / Math.max(1, anchors.length)); });
  }
  // a spring layout as the start for the grid search
  function springs(g) {
    const { W, H } = g, list = [...g.nodes.values()], E = g.E, CX = W * 0.5, CY = H / 2;
    for (const n of list) {
      if (n.kind === 'site' || n.kind === 'anchor') continue;
      if (n.kind === 'access') {
        const s = g.nodes.get('S:' + n.site), sib = list.filter(m => m.kind === 'access' && m.site === n.site).map(m => m.id).sort();
        const a = Math.atan2(CY - s.y, CX - s.x) + (sib.indexOf(n.id) - (sib.length - 1) / 2) * 0.6;
        n.x = s.x + Math.cos(a) * 140; n.y = s.y + Math.sin(a) * 110; continue;
      }
      const ss = [...n.routes].map(ri => g.nodes.get(g.paths[ri][0])).filter(Boolean);
      n.x = ss.reduce((a, s) => a + s.x, 0) / (ss.length || 1) + 250; n.y = ss.reduce((a, s) => a + s.y, 0) / (ss.length || 1) + ((n.label || '').length % 7) * 9;
    }
    const free = n => n.kind === 'transit' || n.kind === 'anchor';
    for (let it = 0, N = 1000; it < N; it++) {
      const t = 1 - it / N;
      for (const n of list) { n.fx = 0; n.fy = 0; }
      for (let i = 0; i < list.length; i++) for (let j = i + 1; j < list.length; j++) {
        const a = list[i], b = list[j], ba = box(a), bb = box(b);
        let dx = b.x - a.x, dy = b.y - a.y; if (!dx && !dy) { dx = 1; dy = 1; }
        const ox = (ba.w + bb.w) / 2 + 26 - Math.abs(dx), oy = (ba.h + bb.h) / 2 + 22 - Math.abs(dy);
        if (ox > 0 && oy > 0) { if (ox < oy) { const f = ox * 0.5 * Math.sign(dx); a.fx -= f; b.fx += f; } else { const f = oy * 0.5 * Math.sign(dy); a.fy -= f; b.fy += f; } }
        const d2 = dx * dx + dy * dy, rep = 9000 / Math.max(d2, 400), d = Math.sqrt(d2);
        a.fx -= dx / d * rep; a.fy -= dy / d * rep; b.fx += dx / d * rep; b.fy += dy / d * rep;
      }
      for (const e of E) {
        const a = g.nodes.get(e.a), b = g.nodes.get(e.b), dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1;
        const f = (d - 170) * 0.03; a.fx += dx / d * f; a.fy += dy / d * f; b.fx -= dx / d * f; b.fy -= dy / d * f;
      }
      for (const n of list) {
        if (!free(n)) continue;
        if (n.kind === 'anchor') n.fx = 0;
        const fl = Math.hypot(n.fx, n.fy) || 1, m = Math.min(fl, 18 * t + 1);
        n.x = Math.max(80, Math.min(W - 120, n.x + n.fx / fl * m)); n.y = Math.max(50, Math.min(H - 40, n.y + n.fy / fl * m));
      }
    }
  }
  // the grid search: cost of everything that depends on one node, annealing from fixed seeds, then a hill climb
  async function gridSearch(g, quick) {
    const { W, H } = g, list = [...g.nodes.values()], nodes = g.nodes;
    // runs in slices, so the page stays responsive (the old picture stays until the new one is ready)
    let t = performance.now();
    const yieldNow = async () => { if (performance.now() - t > 30) { await nextTask(); t = performance.now(); } };
    for (const n of list) { n.gx0 ??= n.x; n.gy0 ??= n.y; n.x = Math.round(n.x / G) * G; n.y = Math.round(n.y / G) * G; }
    const EE = g.E.map(e => ({ e, a: nodes.get(e.a), b: nodes.get(e.b) }));
    const inc = new Map(list.map(n => [n, []])); for (const x of EE) { inc.get(x.a).push(x); inc.get(x.b).push(x); }
    const byNode = new Map(); g.paths.forEach((ids, pi) => ids && new Set(ids).forEach(id => { const n = nodes.get(id); (byNode.get(n) || byNode.set(n, []).get(n)).push(pi); }));
    const half = n => { const b = box(n); return [b.w / 2, b.h / 2]; };
    const segsOf = x => { const p = octiRoute(x.a, x.b, x.e.shape), s = []; for (let i = 1; i < p.length; i++) s.push([p[i - 1], p[i]]); return s; };
    function cost(n) {
      let c = 0;
      const mine = inc.get(n), mySegs = mine.map(segsOf);
      for (let i = 0; i < mine.length; i++) for (const y of EE) {
        if (y === mine[i] || y.a === mine[i].a || y.a === mine[i].b || y.b === mine[i].a || y.b === mine[i].b) continue;
        const ys = segsOf(y);
        for (const s1 of mySegs[i]) for (const s2 of ys) {
          const X = segPoint(s1[0], s1[1], s2[0], s2[1], 0.002); if (!X) continue;
          c += COST.cross;
          if ([s1[0], s1[1], s2[0], s2[1]].some(q => Math.hypot(q[0] - X[0], q[1] - X[1]) < 16)) c += COST.cross * 0.6;
        }
      }
      for (const x of mine) { const o = x.a === n ? x.b : x.a, d = Math.hypot(o.x - n.x, o.y - n.y);
        const want = 4 * G + (half(n)[0] + half(o)[0]) * 0.6; c += COST.len * ((d - want) / want) ** 2 * 10; if (d < 2 * G) c += 400; }
      for (let i = 0; i < mine.length; i++) for (const m of list) {
        if (m === mine[i].a || m === mine[i].b) continue;
        const [hw, hh] = half(m);
        const big = m.kind === 'site' || m.kind === 'anchor', mg = big ? 16 : 12;
        for (const s of mySegs[i]) if (segRect(s[0], s[1], m.x - hw - mg, m.y - hh - mg, m.x + hw + mg, m.y + hh + mg)) c += big ? COST.site : COST.cross * 2;
      }
      const [nw, nh] = half(n);
      for (const y of EE) { if (y.a === n || y.b === n) continue;
        for (const s of segsOf(y)) if (segRect(s[0], s[1], n.x - nw - 12, n.y - nh - 10, n.x + nw + 12, n.y + nh + 10)) c += n.kind === 'anchor' || n.kind === 'site' ? COST.site : COST.cross * 2; }
      for (let i = 0; i < mine.length; i++) for (const y of EE) {
        if (y === mine[i]) continue;
        for (const s1 of mySegs[i]) for (const s2 of segsOf(y)) c += COST.cross * 4 * overlapLen(s1, s2) / G; // sharing a track: worse than crossing
      }
      for (const m of list) { if (m === n) continue; const [mw, mh] = half(m);
        const ox = nw + mw + 24 - Math.abs(m.x - n.x), oy = nh + mh + 18 - Math.abs(m.y - n.y);
        if (ox > 0 && oy > 0) c += 200 * Math.min(ox, oy) / G * 5; }
      c += (n.kind === 'anchor' ? 1.5 : COST.geo) * Math.hypot(n.x - n.gx0, n.y - n.gy0) / G;
      const near = (acc, s) => { const d = Math.hypot(acc.x - s.x, acc.y - s.y) / G; return d > 2.3 ? (d - 2.3) * 3000 : 0; };
      if (n.kind === 'access') c += near(n, nodes.get('S:' + n.site));
      if (n.kind === 'anchor' && Math.abs(n.x - n.gx0) > 1) c += 2000; // the internet targets stay in their column
      if (n.x < nw + 20 || n.x > W - nw - 20 || n.y < nh + 20 || n.y > H - nh - 20) c += 1000;
      return c;
    }
    const order = list.filter(n => n.kind !== 'site').sort((a, b) => a.id.localeCompare(b.id));
    let seed = 7; const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; };
    const STEPS = quick ? 2500 : 9000, T0 = quick ? 60 : 300;
    // a link's shape: cost of both its ends, keep the cheapest (sites' links too – they can't move otherwise)
    const bestShape = x => { let bs = x.e.shape || 0, bc = Infinity;
      for (const sh of [0, 1, 2]) { x.e.shape = sh; const c = cost(x.a) + cost(x.b); if (c < bc - 0.01) { bc = c; bs = sh; } }
      x.e.shape = bs; };
    for (let k = 0; k < STEPS; k++) {
      await yieldNow();
      if (k % 4 === 3) { // now and then a link changes its shape instead of a node its place
        const T = T0 * Math.pow(0.002, k / STEPS), x = EE[Math.floor(rnd() * EE.length)], s0 = x.e.shape || 0, c0 = cost(x.a) + cost(x.b);
        x.e.shape = (s0 + 1 + Math.floor(rnd() * 2)) % 3;
        const d = cost(x.a) + cost(x.b) - c0; if (d > 0 && rnd() >= Math.exp(-d / T)) x.e.shape = s0;
        continue;
      }
      const T = T0 * Math.pow(0.002, k / STEPS), n = order[Math.floor(rnd() * order.length)], R = Math.max(1, Math.round((quick ? 2 : 5) * (1 - k / STEPS)));
      const x0 = n.x, y0 = n.y, c0 = cost(n);
      n.x = x0 + Math.round((rnd() * 2 - 1) * R) * G; n.y = y0 + Math.round((rnd() * 2 - 1) * R) * G;
      const d = cost(n) - c0;
      if (d > 0 && rnd() >= Math.exp(-d / T)) { n.x = x0; n.y = y0; }
    }
    for (const R of [3, 2, 2, 1, 1, 1, 1]) {
      let moved = 0;
      for (const n of order) {
        await yieldNow();
        const x0 = n.x, y0 = n.y; let bc = cost(n), bx = x0, by = y0;
        for (let i = -R; i <= R; i++) for (let j = -R; j <= R; j++) {
          if (!i && !j) continue;
          n.x = x0 + i * G; n.y = y0 + j * G;
          const c = cost(n); if (c < bc - 0.01) { bc = c; bx = n.x; by = n.y; }
        }
        n.x = bx; n.y = by; if (bx !== x0 || by !== y0) moved++;
      }
      for (const x of EE) { await yieldNow(); const s0 = x.e.shape || 0; bestShape(x); if (x.e.shape !== s0) moved++; }
      if (!moved && R === 1) break;
    }
  }

  // ---------- cache: per mode, the positions of the last layout and the graph they belong to ----------
  const memo = {}, KEY = 'netmap.metro2.'; // metro2: layouts with link shapes and the rule against lines through sites
  const sigOf = (g, sites) => JSON.stringify([[...g.nodes.keys()].sort(), g.E.map(e => e.a + '~' + e.b).sort(), sites.map(s => [s.id, s.location])]);
  // positions from the cache when the graph is the same; null when a layout has to be computed
  function cachedLayout(g, sites, mode) {
    const sig = sigOf(g, sites);
    let saved = memo[mode];
    if (!saved || saved.sig !== sig) try { saved = JSON.parse(localStorage.getItem(KEY + mode) || 'null'); } catch (e) { saved = null; }
    if (!saved || saved.sig !== sig) return null;
    memo[mode] = saved;
    for (const n of g.nodes.values()) if (saved.pos[n.id]) [n.x, n.y] = saved.pos[n.id];
    for (const e of g.E) e.shape = saved.shape?.[e.a + '~' + e.b] || 0;
    return saved;
  }
  async function computeLayout(g, sites, mode) {
    const sig = sigOf(g, sites);
    let saved = memo[mode];
    if (!saved) try { saved = JSON.parse(localStorage.getItem(KEY + mode) || 'null'); } catch (e) { saved = null; }
    placeFixed(g, sites);
    springs(g);
    const others = [...g.nodes.values()].filter(n => n.kind !== 'site'), known = saved ? others.filter(n => saved.pos[n.id]) : [];
    if (known.length >= others.length * 0.7) { // mostly the same graph: start from the previous positions, search briefly
      for (const n of known) { n.gx0 = n.x; n.gy0 = n.y; [n.x, n.y] = saved.pos[n.id]; }
      for (const e of g.E) e.shape = saved.shape?.[e.a + '~' + e.b] || 0;
      await gridSearch(g, true);
    } else await gridSearch(g, false);
    const pos = {}, shape = {}; for (const n of g.nodes.values()) pos[n.id] = [n.x, n.y];
    for (const e of g.E) if (e.shape) shape[e.a + '~' + e.b] = e.shape;
    memo[mode] = { sig, pos, shape };
    try { localStorage.setItem(KEY + mode, JSON.stringify(memo[mode])); } catch (e) { }
  }

  // ---------- drawing ----------
  function render(g, o) {
    const nodes = g.nodes, list = [...nodes.values()], E = g.E;
    const centre = e => octiRoute(nodes.get(e.a), nodes.get(e.b), e.shape);
    const srcOrder = s => o.order.indexOf(s);
    const drawn = [...E].sort((p, q) => p.srcs.size - q.srcs.size);
    const dotR = new Map(list.map(n => [n, 7]));
    for (const e of E) for (const id of [e.a, e.b]) { const n = nodes.get(id); dotR.set(n, Math.max(dotR.get(n), e.srcs.size * LANE / 2 + 3.5)); }
    // crossings that get a bridge: not at a station, not under a box, one per spot
    const nearNode = X => list.some(n => {
      if (n.kind === 'site' || n.kind === 'anchor') { const b = box(n); return Math.abs(X[0] - n.x) < b.w / 2 + 12 && Math.abs(X[1] - n.y) < b.h / 2 + 12; }
      return Math.hypot(X[0] - n.x, X[1] - n.y) < dotR.get(n) + 28; });
    const all = [], allX = [];
    for (let j = 0; j < drawn.length; j++) for (let i = 0; i < j; i++) {
      const up = drawn[j], lo = drawn[i];
      if (up.a === lo.a || up.a === lo.b || up.b === lo.a || up.b === lo.b) continue;
      const pu = centre(up), pl = centre(lo), ends = [pu[0], pu[pu.length - 1], pl[0], pl[pl.length - 1]], found = [];
      for (let k = 1; k < pu.length; k++) for (let m = 1; m < pl.length; m++) {
        const X = segPoint(pu[k - 1], pu[k], pl[m - 1], pl[m], 0.002);
        if (!X || ends.some(q => Math.hypot(q[0] - X[0], q[1] - X[1]) < 22) || found.some(q => Math.hypot(q[0] - X[0], q[1] - X[1]) < 4)) continue;
        if (nearNode(X) || allX.some(q => Math.hypot(q[0] - X[0], q[1] - X[1]) < 8)) continue;
        found.push(X); allX.push(X);
        const ux = pu[k][0] - pu[k - 1][0], uy = pu[k][1] - pu[k - 1][1], ul = Math.hypot(ux, uy) || 1;
        all.push({ up, lo, X, u: [ux / ul, uy / ul], lw: lo.srcs.size * LANE });
      }
    }
    const lanesOf = e => { const srcs = [...e.srcs.keys()].sort((p, q) => srcOrder(p) - srcOrder(q));
      return srcs.map((s, i) => ({ o: (i - (srcs.length - 1) / 2) * LANE, color: o.color[s] || 'var(--muted)', width: Math.min(4, 1.6 + e.srcs.get(s) * 0.6),
        routes: [...e.routes].filter(ri => o.routes[ri].from === s) })); };
    // labels where they hit the fewest lines and other labels; placed first, so the arrows can keep clear of them
    const placed = [], segs = [], lbl = new Map();
    for (const e of E) { const p = centre(e); for (let i = 1; i < p.length; i++) segs.push([p[i - 1], p[i]]); }
    const hitSeg = r => segs.reduce((c, [a, b]) => c + (segBox(a[0], a[1], b[0], b[1], r.x1, r.y1, r.x2, r.y2) ? 1 : 0), 0);
    for (const n of list) {
      if (n.kind === 'site' || n.kind === 'anchor') { const b = box(n); placed.push({ x1: n.x - b.w / 2 - 3, y1: n.y - b.h / 2 - 3, x2: n.x + b.w / 2 + 3, y2: n.y + b.h / 2 + 3 }); }
      else { const r = dotR.get(n) + 2; placed.push({ x1: n.x - r, y1: n.y - r, x2: n.x + r, y2: n.y + r }); }
    }
    for (const n of list) {
      if (n.kind === 'site' || n.kind === 'anchor') continue;
      const sub = (n.sub ? n.sub + ' · ' : '') + (n.rtt < Infinity ? o.fmtMs(n.rtt) : '');
      const w = Math.max(n.label.length * 6.8, sub.length * 6.2) + 4, h = 30, gp = dotR.get(n) + 5, g2 = dotR.get(n) + 2;
      const cands = [[n.x - w / 2, n.y - gp - h], [n.x - w / 2, n.y + gp], [n.x + gp + 1, n.y - h / 2], [n.x - gp - 1 - w, n.y - h / 2],
        [n.x + g2, n.y - g2 - h, 1], [n.x - g2 - w, n.y - g2 - h, 1], [n.x + g2, n.y + g2, 1], [n.x - g2 - w, n.y + g2, 1]];
      let best = null;
      for (const [x, y, diag] of cands) {
        const r = { x1: x, y1: y, x2: x + w, y2: y + h };
        const c = placed.reduce((t, p) => t + (r.x1 < p.x2 && r.x2 > p.x1 && r.y1 < p.y2 && r.y2 > p.y1 ? 10 : 0), 0) + hitSeg(r) * 4 + (diag ? 1 : 0);
        if (!best || c < best.c) best = { r, c };
      }
      placed.push(best.r); lbl.set(n, { r: best.r, sub });
    }
    const labelRects = [...lbl.values()].map(l => l.r);
    // which way a lane's routes run over a link: +1 from e.a to e.b, -1 the other way (both: routes of that start
    // site cross the link in both directions)
    const dirsOf = (e, routes) => new Set(routes.map(ri => { const p = g.paths[ri]; return p.indexOf(e.a) < p.indexOf(e.b) ? 1 : -1; }));
    // an arrow on the lane, where it is clear of stations, boxes and bridges
    const arrowOf = (e, l, pts, k, nl) => {
      const L = polyLen(pts); if (L < 64) return '';
      const st = (k - (nl - 1) / 2) * 15; // lanes side by side: arrows staggered along the link, never side by side
      const clear = q => !list.some(n => n.kind === 'site' || n.kind === 'anchor' ? Math.abs(q[0] - n.x) < box(n).w / 2 + 10 && Math.abs(q[1] - n.y) < box(n).h / 2 + 10 : Math.hypot(q[0] - n.x, q[1] - n.y) < dotR.get(n) + 12)
        && !allX.some(X => Math.hypot(q[0] - X[0], q[1] - X[1]) < 22)
        && !labelRects.some(r => q[0] > r.x1 - 6 && q[0] < r.x2 + 6 && q[1] > r.y1 - 4 && q[1] < r.y2 + 4);
      const at = [0.5, 0.4, 0.6, 0.3, 0.7, 0.22, 0.78].map(f => f * L + st).find(t => t > 14 && t < L - 14 && clear(pointAt(pts, t).p));
      if (at === undefined) return '';
      const dirs = dirsOf(e, l.routes), hw = l.width / 2 + 3, len = 10;
      const tri = (t, sd) => { const [tx, ty] = tangentAt(pts, t).map(v => v * sd), p = pointAt(pts, t).p, nx = -ty, ny = tx;
        const tip = [p[0] + tx * len / 2, p[1] + ty * len / 2], b = [p[0] - tx * len / 2, p[1] - ty * len / 2];
        return `M${tip[0].toFixed(1)},${tip[1].toFixed(1)} L${(b[0] + nx * hw).toFixed(1)},${(b[1] + ny * hw).toFixed(1)} L${(b[0] - nx * hw).toFixed(1)},${(b[1] - ny * hw).toFixed(1)} Z`; };
      const d = dirs.size > 1 ? tri(at + 6, 1) + tri(at - 6, -1) : tri(at, [...dirs][0]);
      return `<path class="pe pa" data-r="${l.routes.join(' ')}" d="${d}" style="fill:${l.color};stroke:none"/>`;
    };
    const drawLanes = (e, pts, piece) => lanesOf(e).map((l, k, ls) => { const lp = offsetLine(pts, l.o);
      return `<path class="pe" data-r="${l.routes.join(' ')}" d="${pathD(lp)}" stroke="${l.color}" stroke-width="${l.width}"${piece ? ' style="stroke-linecap:butt"' : ''}/>` + (piece ? '' : arrowOf(e, l, lp, k, ls.length)); }).join('');
    // bridges: crossings close together on one upper link or on parallel ones side by side share one deck
    const root = all.map((_, i) => i), find = i => root[i] === i ? i : (root[i] = find(root[i]));
    for (let i = 0; i < all.length; i++) for (let j = i + 1; j < all.length; j++) {
      const a = all[i], b = all[j];
      if (Math.hypot(a.X[0] - b.X[0], a.X[1] - b.X[1]) < 30 && Math.abs(a.u[0] * b.u[0] + a.u[1] * b.u[1]) > 0.97) root[find(i)] = find(j);
    }
    const clusters = new Map(); all.forEach((c, i) => { const k = find(i); (clusters.get(k) || clusters.set(k, []).get(k)).push(c); });
    const idx = new Map(drawn.map((e, i) => [e, i])), bridges = [];
    for (const cl of clusters.values()) {
      const ref = cl[0], P = centre(ref.up), sX = projectS(P, ref.X), base = pointAt(P, sX).p, tX = tangentAt(P, sX), nX = [-tX[1], tX[0]];
      const ups = [...new Set(cl.map(c => c.up))];
      let offLo = Infinity, offHi = -Infinity;
      for (const u of ups) { const Q = centre(u), q = pointAt(Q, projectS(Q, ref.X)).p, t = (q[0] - base[0]) * nX[0] + (q[1] - base[1]) * nX[1], hw = u.srcs.size * LANE / 2;
        offLo = Math.min(offLo, t - hw); offHi = Math.max(offHi, t + hw); }
      offLo -= RAIL; offHi += RAIL;
      const eLo = offsetLine(P, offLo), eHi = offsetLine(P, offHi);
      let s0 = Infinity, s1 = -Infinity;
      for (const c of cl) { const low = centre(c.lo);
        for (const edge of [eLo, eHi]) for (const h of polyHits(low, edge)) {
          if (Math.hypot(h.p[0] - c.X[0], h.p[1] - c.X[1]) > 40) continue;
          const sp = projectS(P, h.p), tl = tangentAt(low, projectS(low, h.p)), tp = tangentAt(P, sp);
          const sin = Math.max(0.35, Math.abs(tp[0] * tl[1] - tp[1] * tl[0])), pad = (c.lw / 2) / sin + 2.5;
          s0 = Math.min(s0, sp - pad); s1 = Math.max(s1, sp + pad); } }
      if (!isFinite(s0)) continue;
      const C = subPoly(P, s0, s1); if (C.length < 2) continue;
      const L1 = offsetLine(C, offLo), L2 = offsetLine(C, offHi);
      // every link passing through the deck goes under it; painter's order: after them, before its upper links
      const passing = E.filter(x => !ups.includes(x) && (polyHits(centre(x), L1).length || polyHits(centre(x), L2).length));
      const lowIdx = Math.max(...cl.map(c => idx.get(c.lo)), ...passing.map(x => idx.get(x)));
      const at = ups.map(u => idx.get(u)).filter(i => i > lowIdx).sort((x, y) => x - y)[0];
      if (at === undefined) continue;
      const rs = [...new Set(ups.flatMap(u => [...u.routes]))];
      bridges.push({ at, C, L1, L2, before: ups.filter(u => idx.get(u) < at), rs });
    }
    let s = '';
    for (let k = 0; k < drawn.length; k++) {
      for (const br of bridges) {
        if (br.at !== k) continue;
        s += `<path class="pdeck" d="${pathD([...br.L1, ...[...br.L2].reverse()])} Z"/>`;
        const cA = br.C[0], cB = br.C[br.C.length - 1];
        for (const u of br.before) { const Q = centre(u), a = projectS(Q, cA), b = projectS(Q, cB); s += drawLanes(u, subPoly(Q, Math.min(a, b), Math.max(a, b)), true); }
      }
      s += drawLanes(drawn[k], centre(drawn[k]));
    }
    for (const br of bridges) for (const [rail, sd] of [[br.L1, -1], [br.L2, 1]]) {
      const f = 2.2, t0 = tangentAt(rail, 0), t1 = tangentAt(rail, polyLen(rail)), n0 = [-t0[1] * sd, t0[0] * sd], n1 = [-t1[1] * sd, t1[0] * sd];
      const a0 = rail[0], a1 = rail[rail.length - 1];
      const f0 = [a0[0] - t0[0] * f + n0[0] * f, a0[1] - t0[1] * f + n0[1] * f], f1 = [a1[0] + t1[0] * f + n1[0] * f, a1[1] + t1[1] * f + n1[1] * f];
      s += `<path class="prail" data-r="${br.rs.join(' ')}" d="${pathD([f0, ...rail, f1])}"/>`;
    }
    // boxes
    for (const n of list) {
      const r = [...n.routes].join(' ');
      if (n.kind === 'site') {
        const lb = o.siteLabel(n.site);
        s += `<g class="pn msite" data-n="${esc(n.id)}" data-r="${r}" data-href="#site=${esc(n.site)}"><rect x="${n.x - 75}" y="${n.y - 25}" width="150" height="50" rx="9"/>` +
          `<text class="mt1" x="${n.x}" y="${n.y + 6}" text-anchor="middle">${esc(lb)}</text><title>${esc(lb)} (click to keep its routes highlighted)</title></g>`;
      } else if (n.kind === 'anchor') {
        s += `<g class="pn manchor" data-n="${esc(n.id)}" data-r="${r}"><rect x="${n.x - 55}" y="${n.y - 25}" width="110" height="50" rx="9"/>` +
          `<text class="mt1" x="${n.x}" y="${n.y - 1}" text-anchor="middle">${esc(n.label)}</text><text class="mt2" x="${n.x}" y="${n.y + 16}" text-anchor="middle">internet</text>` +
          `<title>${esc(n.label)}: reached by ${n.routes.size} routes</title></g>`;
      }
    }
    // stations with their labels (placed before the lines are drawn)
    for (const n of list) {
      if (n.kind === 'site' || n.kind === 'anchor') continue;
      const { r: rect, sub } = lbl.get(n), best = { r: rect };
      const cx = (best.r.x1 + best.r.x2) / 2, r = [...n.routes].join(' ');
      const shared = n.kind === 'transit' && new Set([...n.routes].map(ri => o.routes[ri].from)).size > 1;
      const role = n.kind === 'access' ? (o.routes[[...n.routes][0]]?.from === n.site ? `${o.siteLabel(n.site)}'s first hop` : `${o.siteLabel(n.site)}'s network`) : 'transit';
      const tip = [n.label + ' (' + role + ')', [...n.ips].slice(0, 8).join(', ') + (n.ips.size > 8 ? ' …' : ''), [...n.names].slice(0, 3).join(', '),
        n.rtt < Infinity ? 'fastest answer ' + o.fmtMs(n.rtt) : '',
        'on ' + n.routes.size + ' route' + (n.routes.size > 1 ? 's' : '') + ': ' + [...n.routes].slice(0, 8).map(ri => `${o.routes[ri].probe} → ${o.routes[ri].anchor || o.siteLabel(o.routes[ri].to)}`).join('; ')].filter(Boolean).join('\n');
      s += `<g class="pn mstop${shared ? ' shared' : ''}" data-n="${esc(n.id)}" data-r="${r}"><circle cx="${n.x}" cy="${n.y}" r="${dotR.get(n).toFixed(1)}"${n.kind === 'access' ? ` style="stroke:${o.color[n.site] || ''}"` : ''}/>` +
        `<text class="mlbl" x="${cx}" y="${best.r.y1 + 12}" text-anchor="middle">${esc(n.label)}</text>` +
        (sub ? `<text class="mrtt" x="${cx}" y="${best.r.y1 + 26}" text-anchor="middle">${esc(sub)}</text>` : '') + `<title>${esc(tip)}</title></g>`;
    }
    // what was drawn, so the view frames the drawing (a stop may sit outside the planned canvas)
    const bb = [Infinity, Infinity, -Infinity, -Infinity], grow = (x1, y1, x2, y2) => { bb[0] = Math.min(bb[0], x1); bb[1] = Math.min(bb[1], y1); bb[2] = Math.max(bb[2], x2); bb[3] = Math.max(bb[3], y2); };
    for (const n of list) { const b = n.kind === 'site' || n.kind === 'anchor' ? box(n) : { w: 2 * dotR.get(n), h: 2 * dotR.get(n) }; grow(n.x - b.w / 2, n.y - b.h / 2, n.x + b.w / 2, n.y + b.h / 2); }
    for (const { r } of lbl.values()) grow(r.x1, r.y1, r.x2, r.y2);
    for (const e of E) for (const q of centre(e)) { const w = e.srcs.size * LANE / 2 + 3; grow(q[0] - w, q[1] - w, q[0] + w, q[1] + w); }
    g.bounds = { x: bb[0] - 24, y: bb[1] - 24, w: bb[2] - bb[0] + 48, h: bb[3] - bb[1] + 48 };
    return s;
  }

  // draw(svg, {routes, seqs, sites: [{id, location}], order, color, mode, siteLabel, fmtMs, note, after}): draws at
  // once when the layout of this graph is known; otherwise computes it in the background (note() tells) and draws then
  const jobs = {};
  function drawNow(svg, g, o) {
    svg.classList.add('paths');
    svg.innerHTML = render(g, o);
    const B = g.bounds;
    svg.style.aspectRatio = `${Math.round(B.w)} / ${Math.round(B.h)}`;
    panZoom(svg, B, o.mode);
    o.after?.(svg);
  }

  // ---------- pan and zoom inside the map (the page's own zoom stays as it is) ----------
  // pinch or ctrl + scroll zooms at the pointer, scroll moves a zoomed-in map, drag moves it, + / − / fit buttons;
  // the view is kept per mode across redraws, a drag never counts as a click
  const views = {};
  function panZoom(svg, B, mode) { // B: the drawing's extent
    const old = views[mode], same = old && ['X0', 'Y0', 'W', 'H'].every((k, i) => Math.abs(old[k] - [B.x, B.y, B.w, B.h][i]) < 0.5);
    const pz = svg.__pz ||= setupPanZoom(svg);
    pz.mode = mode; pz.X0 = B.x; pz.Y0 = B.y; pz.W = B.w; pz.H = B.h;
    pz.set(same ? old : { x: B.x, y: B.y, w: B.w });
  }
  function setupPanZoom(svg) {
    const pz = {};
    pz.set = v => {
      const { X0, Y0, W, H } = pz, w = Math.max(W / 16, Math.min(W, v.w)), h = w * H / W;
      const x = Math.max(X0, Math.min(X0 + W - w, v.x)), y = Math.max(Y0, Math.min(Y0 + H - h, v.y));
      pz.v = views[pz.mode] = { x, y, w, X0, Y0, W, H };
      svg.setAttribute('viewBox', `${x.toFixed(1)} ${y.toFixed(1)} ${w.toFixed(1)} ${h.toFixed(1)}`);
      svg.classList.toggle('pzoomed', w < W - 0.5);
    };
    const toSvg = (cx, cy) => { const m = svg.getScreenCTM(); return m ? [(cx - m.e) / m.a, (cy - m.f) / m.d] : [0, 0]; };
    const zoomAt = (cx, cy, k) => { const [px, py] = toSvg(cx, cy), v = pz.v, w = Math.max(pz.W / 16, Math.min(pz.W, v.w * k)), r = w / v.w;
      pz.set({ x: px - (px - v.x) * r, y: py - (py - v.y) * r, w }); };
    const panBy = (dx, dy) => { const m = svg.getScreenCTM(); if (m) pz.set({ ...pz.v, x: pz.v.x - dx / m.a, y: pz.v.y - dy / m.d }); };
    svg.addEventListener('wheel', e => {
      if (!svg.classList.contains('paths')) return;
      if (e.ctrlKey) { e.preventDefault(); zoomAt(e.clientX, e.clientY, Math.exp(Math.max(-50, Math.min(50, e.deltaY)) * 0.012)); }
      else if (pz.v.w < pz.W - 0.5) { e.preventDefault(); panBy(-e.deltaX, -e.deltaY); } // zoomed in: scrolling moves the map
    }, { passive: false });
    const pts = new Map(); let start = null, moved = false;
    svg.addEventListener('pointerdown', e => {
      if (!svg.classList.contains('paths') || e.button) return;
      pts.set(e.pointerId, [e.clientX, e.clientY]); moved = false;
      start = pts.size === 2 ? { pinch: [...pts.values()] } : { at: [e.clientX, e.clientY] };
    });
    svg.addEventListener('pointermove', e => {
      if (!pts.has(e.pointerId)) return;
      const prev = pts.get(e.pointerId); pts.set(e.pointerId, [e.clientX, e.clientY]);
      if (pts.size === 2) { // two fingers: zoom by their distance, move by their middle
        const [a, b] = [...pts.values()], [a0, b0] = start.pinch || [a, b], d0 = Math.hypot(a0[0] - b0[0], a0[1] - b0[1]), d = Math.hypot(a[0] - b[0], a[1] - b[1]);
        if (d0 > 0 && d > 0) zoomAt((a[0] + b[0]) / 2, (a[1] + b[1]) / 2, d0 / d);
        start.pinch = [a, b]; moved = true; return;
      }
      if (!moved && Math.hypot(e.clientX - start.at[0], e.clientY - start.at[1]) < 5) return;
      if (!moved) { moved = true; try { svg.setPointerCapture(e.pointerId); } catch (err) { } svg.classList.add('pdrag'); }
      panBy(e.clientX - prev[0], e.clientY - prev[1]);
    });
    const up = e => { pts.delete(e.pointerId); if (!pts.size) svg.classList.remove('pdrag'); };
    svg.addEventListener('pointerup', up); svg.addEventListener('pointercancel', up);
    svg.addEventListener('click', e => { if (moved) { e.stopImmediatePropagation(); e.preventDefault(); moved = false; } }, true);
    // the buttons sit over the map's corner (shown for Routes / Hops only)
    const bar = document.createElement('div');
    bar.className = 'mzoom';
    bar.innerHTML = '<button data-z="in" title="Zoom in (or pinch / ctrl + scroll)">+</button><button data-z="out" title="Zoom out">−</button><button data-z="fit" title="Whole map">fit</button>';
    bar.addEventListener('click', e => { const z = e.target.closest('[data-z]')?.dataset.z; if (!z) return;
      const r = svg.getBoundingClientRect(), cx = r.left + r.width / 2, cy = r.top + r.height / 2;
      if (z === 'fit') pz.set({ x: pz.X0, y: pz.Y0, w: pz.W }); else zoomAt(cx, cy, z === 'in' ? 1 / 1.5 : 1.5); });
    svg.parentElement.appendChild(bar);
    return pz;
  }
  window.NetmapMetro = {
    draw(svg, o) {
      const g = buildGraph(o.routes, o.seqs, o.sites);
      [g.W, g.H] = sizeOf(g);
      placeFixed(g, o.sites);
      if (cachedLayout(g, o.sites, o.mode)) { drawNow(svg, g, o); return true; }
      const sig = sigOf(g, o.sites), job = jobs[o.mode];
      if (job && job.sig === sig) { job.o = o; return false; } // already being computed: draw the latest request when done
      const j = jobs[o.mode] = { sig, o, svg };
      o.note?.('laying out the route map…');
      computeLayout(g, o.sites, o.mode).catch(e => { console.error('metro layout failed', e); delete jobs[o.mode]; throw e; }).then(() => {
        if (jobs[o.mode] !== j) return; // a newer graph took over
        delete jobs[o.mode];
        if (j.o.mode === o.mode && document.contains(j.svg) && j.o.current?.() !== false) window.NetmapMetro.draw(j.svg, j.o);
      });
      return false;
    },
  };
})();

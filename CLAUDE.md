# netmap

Map and monitoring of a NetBird network. Since 1.0 the monitoring is **path-oriented** (`docs/paths.md`): a core plans
checks for probes placed in every site, every check is a path through components, and a diagnosis finds the fewest
components that explain what fails – one problem per cause. The NetBird configuration map of 0.x is still there
(`/internal`, tab "Internal"; `/config` redirects): the Go server reads the NetBird management API (read-only), merges it with a YAML overlay and serves the
model + a no-build web UI.

## Rules

1. **No personal data in the repository**: no real names, hostnames, domains, LAN/mesh addresses, peer names or
   network details. Examples and tests use made-up names, `example.com`, 192.0.2.x / 203.0.113.x / 10.x.
   Site-specific overlays live outside this repo.
2. **Read-only against NetBird**: only GET requests.
3. **No secrets past the decoder**: `internal/netbird/types.go` has no fields for service passwords, PINs,
   header-auth values or custom target headers – keep it that way; the one exception is the value of the next-hop
   header of a header-routed proxy (`X-Detour-Target`, a URL – `NextHop` drops every other header while decoding);
   token-like path parts are redacted (`RedactPath`). `TestFetchDropsSecrets` and `TestNextHopDropsSecrets` guard this.
4. Push, tag and release only with the owner's OK (a standing OK for routine releases exists).
5. Keep the UI dependency-free (plain HTML/CSS/JS in `web/static`, embedded); keep Go dependencies minimal
   (currently only `go.yaml.in/yaml/v3`).
6. Proxmox: read-only (GET only, PVEAuditor tokens); certificates are pinned, never "skip verify" without a pin.

## Layout

- `cmd/netmap`: config from env; modes: server (core + built-in probe + peer port), `probe`, `worker` (Claude Code answers for the core), `healthcheck`,
  `validate <overlay>`, `ping|trace <host>`.
- `internal/netbird`: API client + minimal types (`Fetch` → `Snapshot`).
- `internal/overlay`: overlay YAML (strict decoding, validation); lean format in `lean.go` (monitoring keys:
  `anchors`, `roles`, site `public_check`, `service_hints.backend_check`, `extra_checks … from`).
- `internal/proxmox`: optional Proxmox source (read-only token, pinned certs, SOCKS proxy) → clusters, nodes, guests, HA, IPs.
- `internal/layout`, `internal/model`: the configuration map (`Build(snapshot, overlay, proxmox)` → JSON model, `Findings`).
- `internal/facts`: what probes report about where they run (`Report`: default gateway, neighbour table, public
  address, NetBird endpoints) and what the core learns from it (`Learned`).
- `internal/model/derive.go`: `Derive` fills in what the overlay doesn't say – site routers, VM addresses from MACs,
  guests not started at boot = intermittent, the public way in, NetBird endpoint checks, mail checks from MX records;
  the overlay always wins. The server runs it before every model build (`/api/v1/learned` shows the result).
- `internal/paths` – the monitoring:
  - `learn.go`: facts intake + MAC table, public-address test mode learning, dropping backends that never answer
    while end to end works, the provider's first router from traceroutes, and `carry` (a check that measures the same
    thing under a new id keeps its history; one that measures differently starts afresh).
  - `topo.go`: `BuildTopology(model, overlay)` → sites (LAN ranges, gateways, router, public address), hosts with roles,
    services with backends, proxy clusters, public entry, anchors, extras.
  - `plan.go`: `Plan(topo, probes, coreSite)` → tasks per probe, each with its `Path` of components; slots so probes
    take turns per target; `NoLoss` for pings that end at a router.
  - `judge.go`: per (check, probe) ring of results + learned normal level / spread / loss → `Verdict` (down, loss,
    latency jump or level shift, tolerance).
  - `diagnose.go`: minimal cover per kind (down / loss / latency; latency clears only for shifts a path can see).
  - `problems.go` + `core.go`: problem lifecycle (pending → open → closed: resolved / new normal / merged), messages,
    route-change evidence, rules (mute), persistence (`paths-state.json`, `problems.jsonl`, `series/*.nmts`).
  - `api.go`: probe protocol (`POST /api/probe/{tasks,results,routes}`) and the UI API `/api/v1/*`; `summary.go`:
    the check list's sparklines + uptime (all series, cached a minute) and a check's 1d/7d/30d availability.
  - Tests: `fixture_test.go` (a made-up network), `diagnose_test.go` (failure scenarios), `core_test.go` (lifecycle,
    shifts, route evidence, new normal).
- `internal/probe`: `netmap probe` (HTTP transport with mesh-first + public fallback, buffering, slots), `Local` transport
  for the core's built-in probe, `facts.go` (gathering: `/proc/net/route`, `/proc/net/arp` + a LAN sweep every 15 min,
  public address from Cloudflare's trace page, NetBird endpoints from a file a root job writes), `watchdog.go` (peer port `/peer`, probes of ≥ 2 sites report a missing core once).
- `internal/geo` (cities table, location codes in reverse-DNS names, the speed-of-light check, overlay
  `hop_locations`), `internal/llm` (language-model backends: any OpenAI chat API, Claude API over plain HTTPS, the worker queue + `netmap
  worker` with the Claude Code CLI), `internal/paths/geo.go` (places for every router of the kept routes,
  `/api/v1/geo`, background lookups, `geo.json`).
- `internal/checks` (ping/TCP/HTTP/backend/DNS/traceroute, no root), `internal/tsdb` (round-robin series files),
  `internal/notify` (Telegram), `internal/server` (sync loop, `/api/model`, `/healthz/monitor`, mounts the core's routes).
- `web/static`: `index.html` + `sites.js` + `sites.css` = the Sites view (site map, matrix, problems, checks,
  services); `metro.js` = the Routes/Hops route map (graph, metro layout, bridges, layout cache); `geo.js` + `basemap.js` = the Geo route map (real map, semantic zoom, cities open into their routers); `config.html` + `app.js` + `app.css` = the configuration map; `charts.js` shared.
- `docs/paths.md` (monitoring design – keep it in step with the code), `docs/overlay.md` (overlay reference),
  `docs/roadmap.md` (0.x, superseded).

## UI conventions (owner feedback)

- Route views (Routes / Hops) are **one graph laid out like a transit map** (metro.js): every site, network/router and
  internet target once; sites at their real coordinates (overlay `location`), a site's first hop beside it; lines only
  horizontal / vertical / 45° on a 40 px grid; coloured lanes per start site side by side (never on top of each
  other); placed by seeded simulated annealing + hill climb over a cost (a line through a site/target box it doesn't end in is practically forbidden – links may bend at either end; crossings incl. on bends, lines through stops,
  shared tracks always worse than a crossing, lengths, labels); layout cached per graph, a changed graph starts from the
  previous positions, computed in slices (the page never freezes). Where links cross without meeting: a **bridge** –
  a deck in the card colour between two rails with flared ends, painted in order (after every line passing under it,
  before its upper links), so lower lines end exactly at the rails at any angle; crossings close together share one.
  No bridge at a station or under a box; a node must never look like a junction of lines it doesn't belong to. The
  agreed prototype is kept outside the repo (site data). Arrows show the direction routes run. Click on a site/stop
  pins its highlight (hover rests) until a click elsewhere or on it again. The map pans/zooms inside its box, never
  the page.
- Clicking a selected thing again unselects it.
- Checks / Services pages (`#checks[/<target>[/<key>]]`, `#services[/…]`): the list of every target on the left (one
  row per thing measured, its probes as dots, sparkline + 24 h uptime from `/api/v1/summary`), folders open where
  something is wrong; on the right the target in full – "seen from" chips (all = one median line per probe, or one
  probe = the SmokePing-style page: figures, 3h–5y, latency + jitter + loss, problems as bands, path, route).
  ↑/↓ steps through the list, ←/→ through the probes, Esc closes. Check lists inside panels default to "not ok".
- A site's panel shows its quality chart (`sitequality.go`, docs/paths.md "UI"): scope chips, 3h–5y, figures (quality
  now / in range, typical and worst delay above normal), the not-fine strip scaled to its data.
- Routers inside a site's own LAN belong to the site (by its LAN ranges), never hardcode hosts.

## Checks before committing

`gofmt -l .` empty, `go vet ./...`, `go test -race ./...`, `node --check web/static/*.js`, and look at the changed views
in a browser against a dev core or a snapshot of real `/api/v1/*` data (no console errors).

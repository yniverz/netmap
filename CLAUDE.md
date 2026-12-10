# netmap

Map and monitoring of a NetBird network. Since 1.0 the monitoring is **path-oriented** (`docs/paths.md`): a brain plans
checks for probes placed in every site, every check is a path through components, and a diagnosis finds the fewest
components that explain what fails – one problem per cause. The NetBird configuration map of 0.x is still there
(`/config`): the Go server reads the NetBird management API (read-only), merges it with a YAML overlay and serves the
model + a no-build web UI.

## Rules

1. **No personal data in the repository**: no real names, hostnames, domains, LAN/mesh addresses, peer names or
   network details. Examples and tests use made-up names, `example.com`, 192.0.2.x / 203.0.113.x / 10.x.
   Site-specific overlays live outside this repo.
2. **Read-only against NetBird**: only GET requests.
3. **No secrets past the decoder**: `internal/netbird/types.go` has no fields for service passwords, PINs,
   header-auth values or custom target headers – keep it that way; token-like path parts are redacted
   (`RedactPath`). `TestFetchDropsSecrets` guards this.
4. Push, tag and release only with the owner's OK (a standing OK for routine releases exists).
5. Keep the UI dependency-free (plain HTML/CSS/JS in `web/static`, embedded); keep Go dependencies minimal
   (currently only `go.yaml.in/yaml/v3`).
6. Proxmox: read-only (GET only, PVEAuditor tokens); certificates are pinned, never "skip verify" without a pin.

## Layout

- `cmd/netmap`: config from env; modes: server (brain + built-in probe + peer port), `probe`, `healthcheck`,
  `validate <overlay>`, `ping|trace <host>`.
- `internal/netbird`: API client + minimal types (`Fetch` → `Snapshot`).
- `internal/overlay`: overlay YAML (strict decoding, validation); lean format in `lean.go` (monitoring keys:
  `anchors`, `roles`, site `public_check`, `service_hints.backend_check`, `extra_checks … from`).
- `internal/proxmox`: optional Proxmox source (read-only token, pinned certs, SOCKS proxy) → clusters, nodes, guests, HA, IPs.
- `internal/layout`, `internal/model`: the configuration map (`Build(snapshot, overlay, proxmox)` → JSON model, `Findings`).
- `internal/paths` – the monitoring:
  - `topo.go`: `BuildTopology(model, overlay)` → sites (LAN ranges, gateways, router, public address), hosts with roles,
    services with backends, proxy clusters, public entry, anchors, extras.
  - `plan.go`: `Plan(topo, probes, brainSite)` → tasks per probe, each with its `Path` of components; slots so probes
    take turns per target; `NoLoss` for pings that end at a router.
  - `judge.go`: per (check, probe) ring of results + learned normal level / spread / loss → `Verdict` (down, loss,
    latency jump or level shift, tolerance).
  - `diagnose.go`: minimal cover per kind (down / loss / latency; latency clears only for shifts a path can see).
  - `problems.go` + `brain.go`: problem lifecycle (pending → open → closed: resolved / new normal / merged), messages,
    route-change evidence, rules (mute), persistence (`paths-state.json`, `problems.jsonl`, `series/*.nmts`).
  - `api.go`: probe protocol (`POST /api/probe/{tasks,results,routes}`) and the UI API `/api/v1/*`.
  - Tests: `fixture_test.go` (a made-up network), `diagnose_test.go` (failure scenarios), `brain_test.go` (lifecycle,
    shifts, route evidence, new normal).
- `internal/probe`: `netmap probe` (HTTP transport with mesh-first + public fallback, buffering, slots), `Local` transport
  for the brain's built-in probe, `watchdog.go` (peer port `/peer`, probes of ≥ 2 sites report a missing brain once).
- `internal/checks` (ping/TCP/HTTP/backend/DNS/traceroute, no root), `internal/tsdb` (round-robin series files),
  `internal/notify` (Telegram), `internal/server` (sync loop, `/api/model`, `/healthz/monitor`, mounts the brain's routes).
- `web/static`: `index.html` + `sites.js` + `sites.css` = the Sites view (site map, Routes/Hops path diagram, matrix,
  problems, checks, services); `config.html` + `app.js` + `app.css` = the configuration map; `charts.js` shared.
- `docs/paths.md` (monitoring design – keep it in step with the code), `docs/overlay.md` (overlay reference),
  `docs/roadmap.md` (0.x, superseded).

## UI conventions (owner feedback)

- Route views are a **layered path diagram** (sources left, targets right, hops in columns; a site's way out next to
  it, the way into a target next to it, transit merged in the middle). Keep crossings minimal: placeholder points for
  links that skip columns, barycenter sweeps over all columns keeping the best, neighbour swaps. No crossing right at a
  site box; nothing hidden under a box; a node must never look like a junction of lines it doesn't belong to.
- Clicking a selected thing again unselects it. Lists of checks default to "not ok".
- Routers inside a site's own LAN belong to the site (by its LAN ranges), never hardcode hosts.

## Checks before committing

`gofmt -l .` empty, `go vet ./...`, `go test -race ./...`, `node --check web/static/*.js`, and look at the changed views
in a browser against a dev brain or a snapshot of real `/api/v1/*` data (no console errors).

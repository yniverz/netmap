# netmap

Live map of a NetBird network: Go server reads the NetBird management API (read-only), merges it with a YAML
overlay (sites, hosts, placement, non-NetBird flows), lays the boxes out and serves the model + a no-build web UI.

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

- `cmd/netmap`: config from env, HTTP server, `healthcheck` subcommand.
- `internal/netbird`: API client + minimal types (`Fetch` → `Snapshot`).
- `internal/overlay`: overlay YAML (strict decoding, validation).
- `internal/proxmox`: optional Proxmox source (read-only token, pinned certs, SOCKS proxy) → clusters, nodes, guests, HA, IPs.
- `internal/layout`: row/column box layout (measure, then arrange with stretch/grow).
- `internal/model`: `Build(snapshot, overlay, proxmox)` (`generated.go`: Proxmox expansion, `extend`, service chips) → the JSON model the browser draws; problems become `Findings`.
- `internal/server`: sync loop (API every interval, overlay mtime every 3 s), last snapshot persisted to
  `$NETMAP_DATA/snapshot.json`, `/api/model`, `POST /api/sync` (needs `X-Netmap: 1`), `X-Netmap-Key` check.
- `internal/checks` (ping/TCP/HTTP, no root), `internal/tsdb` (round-robin series files), `internal/monitor` (derive
  checks from the model, run the server's, probe tasks/results, states), `internal/probe` (`netmap probe`).
- `internal/analyst`: optional incident analysis – evidence → text (`bundle.go`), secret scrubbing + reversible
  pseudonyms (`redact.go`), backends (Ollama/OpenAI-compatible, remote Claude Code worker), queue (`analyst.go`),
  the worker's sandboxed `claude -p` call (`claude.go`). The model never gets tools; see `docs/analyst.md`.
- `web/static`: `index.html`, `app.css`, `app.js` – path computation for policies/routes/services happens here.
- `docs/overlay.md` (overlay reference), `docs/roadmap.md` (monitoring plan: checks, probes, storage).

## Checks before committing

`gofmt -l .` empty, `go vet ./...`, `go test -race ./...`, and click through every tab in a browser against a
real or fixture NetBird (no console errors).

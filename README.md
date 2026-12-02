[![License: NCPUL](https://img.shields.io/badge/license-NCPUL-blue.svg)](./LICENSE.md)
[![ci](https://github.com/yniverz/netmap/actions/workflows/ci.yml/badge.svg)](https://github.com/yniverz/netmap/actions/workflows/ci.yml)

# netmap

**A live map of a [NetBird](https://netbird.io) network.** netmap reads your NetBird management API and draws
every peer on a map of your sites and hosts. Pick groups, policies, routes or services and it shows which paths
are allowed and where traffic goes, hop by hop. A small YAML overlay adds what NetBird can't know: where things
physically are, and traffic that doesn't go through NetBird (port forwards, tunnels, relays).

* 🗺️ **Every peer, always on the map** – placed in sites and hosts from the overlay, online/offline at a glance;
  peers the overlay doesn't mention are placed by rule (routing peers next to their network, others by the subnet
  of their LAN address) or in an "Unplaced" box, so nothing is ever missing
* 🔍 **Ten views on one map** – peers, groups, policies, networks, routes, services, DNS zones, physical sites,
  overlay flows and findings. Select one or several items and they light up, each in its own colour
* 🧭 **Allowed paths, drawn** – a policy shows arrows from every source peer, through the routing peers of a
  network, to each destination; HA routers are drawn side by side; bidirectional rules get arrows on both ends
* 🎯 **Focus that carries over** – select peers, groups or a site, switch to *Policies*, and the policies that
  involve them come first, with their paths emphasised (or everything else hidden)
* 🌐 **Reverse-proxy services** – the public path to the NetBird proxy, the hops to each target (incl. paths,
  bypass rules, direct upstreams), and the direct path for mesh peers
* 📇 **Details everywhere** – click any box for its groups, policies, routes, services and DNS records; every name
  is a link to its view
* ⚠️ **Findings** – unplaced peers and resources, routes without an access-control group (allow-all on the routing
  peer), services that aren't active, overlay typos
* 🔒 **Read-only and secret-free** – only GET requests; service passwords, PINs, header values and custom target
  headers are never decoded, token-like path parts are redacted
* 🐳 Single static binary, distroless image, runs as non-root; no database (the last snapshot is kept on a volume)

## Quick start

1. In NetBird, create a **service user** with the **auditor** role (read-only) and a personal access token for it.
2. Write an overlay (start from [`examples/overlay.yaml`](examples/overlay.yaml); netmap also works without one –
   then all peers and resources are laid out automatically).
3. Run it:

```yaml
# compose.yml
services:
  netmap:
    image: ghcr.io/yniverz/netmap:0.1
    restart: unless-stopped
    ports: ["8080:8080"]
    environment:
      NETMAP_NETBIRD_URL: https://netbird.example.com
      NETMAP_NETBIRD_TOKEN_FILE: /run/secrets/netbird_token
      NETMAP_OVERLAY: /config/overlay.yaml
    volumes:
      - data:/data
      - ./overlay.yaml:/config/overlay.yaml:ro
      - ./netbird_token:/run/secrets/netbird_token:ro   # readable by uid 65532
volumes:
  data:
```

Open `http://localhost:8080`. netmap reads NetBird every minute (*Sync* reads it now) and picks up overlay edits
within a few seconds.

netmap has **no login of its own** and shows your whole network layout. Run it behind an authenticating reverse
proxy – NetBird's own reverse proxy with SSO works well – and set `NETMAP_PROXY_KEY`: every request must then carry
that value in the `X-Netmap-Key` header, which only your proxy adds (in NetBird: a custom header on the service
target).

## Configuration

| Variable | Default | |
|---|---|---|
| `NETMAP_NETBIRD_URL` | – | management URL, e.g. `https://netbird.example.com` (required) |
| `NETMAP_NETBIRD_TOKEN` / `_FILE` | – | personal access token (required; prefer `_FILE`) |
| `NETMAP_OVERLAY` | `$NETMAP_DATA/overlay.yaml` | overlay file; missing = automatic layout; edits apply within seconds |
| `NETMAP_OVERLAY_YAML` | – | the overlay itself instead of a file (wins over `NETMAP_OVERLAY`), e.g. a multi-line block in a compose file – handy when the stack is managed in a UI like Portainer; changes apply on restart. In compose, write `$` as `$$` |
| `NETMAP_PROXY_KEY` / `_FILE` | – | require this value in `X-Netmap-Key` |
| `NETMAP_SYNC_INTERVAL` | `60s` | how often NetBird is read (min. 10s) |
| `NETMAP_LISTEN` | `:8080` | listen address |
| `NETMAP_DATA` | `/data` (image) | keeps `snapshot.json`, the last NetBird read (no secrets) |

## The overlay

The overlay is a tree of boxes. A box with children is a container that lays them out in a `row` or `column`;
sizes are computed, you never give coordinates. A box can be:

* a **site** or **host** (`style: site | host`) – a dashed or solid outline with a title,
* a **NetBird peer** (`peer: <peer name>`),
* anything else (`kind: device | service | external | subnet | router | proxy`), optionally standing for NetBird
  resources (`address:` or `resources: [names]`) or service targets (`endpoints: ["host:port"]`),
* an invisible layout wrapper (no label, no style).

Plus `links` (underlay lines), `flows` (traffic outside NetBird), and `services` (how requests reach the NetBird
proxy). See [docs/overlay.md](docs/overlay.md) for every field.

## Using the map

* **Click** an item in the list to add it (each gets a colour), **Alt+click** to show only that one; the header shows
  the current selection with an × each.
* **Peers / Groups / Physical** set the *focus*: in the other views, items involving the focused peers sort to the top
  with a count, and other paths fade (or disappear with *focus paths only*).
* **Click** any box for its details, **double-click** a peer to select it. Scroll to zoom, drag to pan.

## Roadmap

netmap is meant to grow into the monitoring view of the same map – latency and loss history per peer, network and
site (SmokePing-style graphs), traceroute route history, and up/down checks for services and links with alerts,
checked from netmap itself or from small probes placed in other networks. See [docs/roadmap.md](docs/roadmap.md).

## Development

```sh
NETMAP_NETBIRD_URL=https://netbird.example.com NETMAP_NETBIRD_TOKEN_FILE=./token \
NETMAP_OVERLAY=examples/overlay.yaml NETMAP_DATA=./data NETMAP_LISTEN=127.0.0.1:8080 go run ./cmd/netmap
go test ./...
```

The browser part is plain HTML/CSS/JS in `web/static` (no build step), embedded into the binary.

Releases: push a `vX.Y.Z` tag; GitHub Actions builds `ghcr.io/yniverz/netmap:X.Y.Z` for amd64 and arm64.

## License

[NCPUL](LICENSE.md) – free for non-commercial use.

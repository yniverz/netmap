[![License: NCPUL](https://img.shields.io/badge/license-NCPUL-blue.svg)](./LICENSE.md)
[![ci](https://github.com/yniverz/netmap/actions/workflows/ci.yml/badge.svg)](https://github.com/yniverz/netmap/actions/workflows/ci.yml)

# netmap

**Path monitoring and a live map for a [NetBird](https://netbird.io) network.** Probes in every site measure the
paths between your sites, the internet, your hosts and your reverse-proxy services; netmap works out which part of the
network explains what fails – one problem per cause ("Karlsruhe uplink down"), not one alert per check – and draws the
sites, their routes and the NetBird configuration. Almost everything comes from NetBird, Proxmox and the probes
themselves; a short YAML overlay adds only what nothing can tell (see [Monitoring](#monitoring-paths-between-places)).

The configuration map (`/internal`, tab "Internal"; `/config` redirects) reads your NetBird management API and draws every peer on a map of your sites and
hosts. Pick groups, policies, routes or services and it shows which paths are allowed and where traffic goes, hop by
hop:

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
  headers are never decoded (only a detour target's `X-Detour-Target` URL), token-like path parts are redacted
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
| `NETMAP_SYNC_INTERVAL` | `60s` | how often NetBird (and Proxmox) are read (min. 10s) |
| `NETMAP_PROXMOX` / `_FILE` | – | optional Proxmox clusters to read, see below |
| `NETMAP_PROXMOX_PROXY` | – | e.g. `socks5://netbird:1080` – reach the clusters through a NetBird sidecar |
| `NETMAP_MONITOR` | `on` | `off` disables the checks |
| `NETMAP_PROBES` / `_FILE` | – | probes allowed to report: `name@Site=token;name2=token2` (tokens ≥ 24 characters; `@Site` optional – otherwise the probe's address places it) |
| `NETMAP_PROBE_NAME` | `core` | name of netmap's own built-in probe (it measures from where netmap runs) |
| `NETMAP_SITE` | – | site netmap itself sits in (default: where its address places it) |
| `NETMAP_PEER_LISTEN` | `:8471` | port probes report to over the mesh and ask each other about netmap; `off` to disable |
| `NETMAP_DNS` | – | public resolvers for the checks, e.g. `1.1.1.1,1.0.0.1` (the outside view) |
| `NETMAP_TELEGRAM_TOKEN` / `_FILE` | – | Telegram bot token for alerts (like Uptime Kuma's Telegram notification) |
| `NETMAP_TELEGRAM_CHAT` | – | chat ID the bot writes to |
| `NETMAP_NOTIFY_LATENCY_MS` | `0` | latency problems are sent only once they stayed this many ms above normal for 5 min (0 = all; shown on the page either way, a problem that grows past it is sent then) |
| `NETMAP_NOTIFY_LOSS` | `on` | `off`: loss problems are shown, not sent (outages and certificates are always sent) |
| `NETMAP_PUBLIC_URL` | – | netmap's address, for links in notifications and as the probes' fallback |
| `NETMAP_LLM` | `openai,worker,api` | where router names no rule reads go (Geo map): these backends in order (those not set up are skipped), or `off` |
| `NETMAP_LLM_URL` | – | `openai` backend: base URL of a server with the OpenAI chat API, e.g. `http://ollama:11434/v1` or `https://openwebui.example.com/api` |
| `NETMAP_LLM_KEY` / `_FILE` | – | its API key, if it needs one |
| `NETMAP_WORKER_TOKEN` / `_FILE` | – | bearer token of a `netmap worker` (≥ 24 characters); the worker answers with Claude Code |
| `NETMAP_ANTHROPIC_API_KEY` / `_FILE` | – | Claude API key for the `api` backend |
| `NETMAP_LLM_MODEL` | `claude-haiku-5-5` (`api`) | model of the `openai` (required there) and `api` backends |
| `NETMAP_LISTEN` | `:8080` | listen address |
| `NETMAP_DATA` | `/data` (image) | keeps `snapshot.json`, the last NetBird read (no secrets) |

## The overlay

There are two formats. The **lean format** (recognised by a top-level `sites:` key) holds only what NetBird and
Proxmox can't know – sites as NetBird networks, hosts outside NetBird, additions to known boxes, traffic outside
NetBird, extra checks – and netmap places and arranges everything itself from the live data (a site's subnets,
addresses, client OS for roaming laptops). See [docs/overlay.md](docs/overlay.md#lean-format). The **full format**
below gives you complete control over the arrangement.

The full overlay is a tree of boxes. A box with children is a container that lays them out in a `row` or `column`;
sizes are computed, you never give coordinates. A box can be:

* a **site** or **host** (`style: site | host`) – a dashed or solid outline with a title,
* a **NetBird peer** (`peer: <peer name>`),
* anything else (`kind: device | service | external | subnet | router | proxy`), optionally standing for NetBird
  resources (`address:` or `resources: [names]`) or service targets (`endpoints: ["host:port"]`),
* an invisible layout wrapper (no label, no style).

Plus `links` (underlay lines), `flows` (traffic outside NetBird), and `services` (how requests reach the NetBird
proxy). The traffic of L4 proxy services (clients → proxy instance → target) is drawn as flows by itself; the
hint `used_by` names its real clients. See [docs/overlay.md](docs/overlay.md) for every field.

## Proxmox (optional)

With read-only API tokens netmap draws Proxmox clusters live: nodes, every guest with its state, VMID and address
(container config / running container / guest agent), and which guests are HA-managed – those go into an
"HA guests" area, because HA moves them between nodes. Guests that are NetBird peers are recognised by name or
LAN address. In the overlay a box `proxmox: <cluster name>` marks where a cluster goes.

```sh
# on one node per cluster: a token-only user with the read-only role
pveum user add netmap@pve --comment "netmap (read-only)"
pveum acl modify / --users netmap@pve --roles PVEAuditor
pveum user token add netmap@pve map --privsep 1
pveum acl modify / --tokens 'netmap@pve!map' --roles PVEAuditor
```

```sh
# clusters separated by ";"; one url= per node (tried in order), each pinned to its certificate
NETMAP_PROXMOX='name=home token=netmap@pve!map=<secret> url=https://10.10.0.10:8006#<sha256 fingerprint> url=https://10.10.0.11:8006#<…>'
```

The fingerprint is `openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256` (or `pveproxy-ssl.pem`
if you installed your own certificate) – re-pin after Proxmox renews it. To reach clusters at other sites, run a
NetBird client next to netmap (netstack mode with `NB_SOCKS5_LISTENER_ADDRESS`, inbound blocked, its own group and a
one-way policy to the nodes' port 8006) and set `NETMAP_PROXMOX_PROXY`.

## Monitoring: paths between places

netmap measures **paths** from probes placed in every site and works out which part of the network explains what
fails – one problem per cause instead of one alert per check. The design is in [docs/paths.md](docs/paths.md).

- **netmap itself** is the core (planning, storage, diagnosis, notifications, UI) and has a built-in probe for its
  own site.
- **Probes** – the same binary in probe mode – run in the other sites (two per site make independent witnesses):

  ```sh
  NETMAP_SERVER=http://<netmap mesh IP>:8471,https://netmap.example.com \
  NETMAP_PROBE_TOKEN_FILE=/etc/netmap/probe.token NETMAP_STATE=/var/lib/netmap-probe NETMAP_DNS=1.1.1.1,1.0.0.1 \
  netmap probe
  ```

  A probe reports over the mesh first and through the public URL when that fails (allow `/api/probe/` past your
  SSO proxy – it is authenticated by the probe token). Results are buffered while netmap is away. Probes need
  unprivileged ICMP (`net.ipv4.ping_group_range`) and, for mesh and routed checks, a kernel-mode NetBird client.
  NetBird policies: probes ↔ probes TCP 8471 + ICMP, probes → peers ICMP, and per site ICMP to the other sites' LAN
  resources (not their own LAN – a route for it would capture the probe's own network).
  The NetBird daemon tells only root its management, signal and relay endpoints: a small root job writing
  `netbird status --json` to `/run/netmap-probe/netbird.json` every few minutes lets the probe report them
  (`NETMAP_NETBIRD_STATUS` for another path; netmap's own container needs `/run/netmap-probe` mounted).
- **What probes report** with every task request: their default gateway, their neighbour table (after a light sweep
  of their own subnet), their public address and the NetBird endpoints. From that netmap learns the site routers,
  addresses of VMs without a guest agent (their MAC from Proxmox), the public way in, the NetBird endpoint checks and
  the provider's first router of each site. `GET /api/v1/learned` shows everything learned; the overlay always wins.
- **What is measured**, derived from the map: internet anchors (default 1.1.1.1, 9.9.9.9, 8.8.8.8), every other
  site's public address (ping, or TCP 443/80 when it never answers ping – learned), the other probes over the mesh,
  other sites' gateways and LAN hosts through the gateways, every host and service backend in the probe's own site,
  every reverse-proxy service end to end through the public entry, L4 proxy ports, the NetBird management, signal and
  relay endpoints, mail servers that a service domain's MX points at, the provider's first router, and the overlay's
  `extra_checks` (`… at <box> from all|<site>`). Checks that can never work from one probe (a backend behind a
  firewall that only lets the proxy in, SMTP from a VPS) are dropped there by themselves.
- **Diagnosis**: each check is a path through components (probe, LAN, uplink, internet path, NetBird tunnel,
  gateways, host, proxy, backend, service). netmap finds the fewest components that explain every failing path
  without touching a path that works – for outages, packet loss and latency separately – so a site losing its
  uplink is one problem ("Karlsruhe uplink down"), not twenty.
- **Roles**: laptops and phones (client OS) are never checked; Proxmox guests neither started at boot nor HA-managed
  and hosts named in `roles:` as `intermittent` (a gaming PC) are shown but never notified; stopped guests are off,
  not down.
- **Notifications**: Telegram (`NETMAP_TELEGRAM_*`), one message when a problem opens, an update when its cause
  changes, one when it is resolved. Probes keep the notifier settings and report a missing netmap themselves once
  probes of two sites agree it is gone. Mute a component for a while from its problem page.
- **Watching the watcher**: `GET /healthz/monitor` answers `ok` only while the map syncs, the diagnosis runs and
  notifications go out.

The start page shows the sites around the internet, the site × site path matrix, open problems and the probes;
the NetBird configuration map is under `/internal` (tab "Internal").

### The worker (optional)

`ghcr.io/yniverz/netmap-worker` = netmap + the Claude Code CLI. It asks the core for router names to place and
answers them with Claude Code in headless mode (no tools, no MCP servers, no settings, nothing kept):

```yaml
  netmap-worker:
    image: ghcr.io/yniverz/netmap-worker:<version>
    environment:
      NETMAP_SERVER: http://<netmap address>:8080
      NETMAP_WORKER_TOKEN: <same token as the core's>
      CLAUDE_CODE_OAUTH_TOKEN: <from `claude setup-token`>   # or ANTHROPIC_API_KEY
      # NETMAP_CLAUDE_MODEL: claude-haiku-5-5
    read_only: true
    tmpfs: [/tmp, /home/node]
    cap_drop: [ALL]
```

## Using the map

* **Click** an item in the list to add it (each gets a colour), **Alt+click** to show only that one; the header shows
  the current selection with an × each.
* **Peers / Groups / Physical** set the *focus*: in the other views, items involving the focused peers sort to the top
  with a count, and other paths fade (or disappear with *focus paths only*).
* **Click** any box for its details, **double-click** a peer to select it. Scroll to zoom, drag to pan.
* **Full** (next to Fit) or the **f** key shows only the map – header, list, details and legend hidden – and asks the
  browser for fullscreen; **Esc** or the button again returns. `?view=full` opens the map that way (wall screen,
  tablet, bookmark; plain full window, since browsers allow fullscreen only after a click). While the whole map is
  shown it is fitted again when the window is resized or the layout changes; it keeps updating like the normal view.
  Combine with `#node=<box id>` to start zoomed onto one box.

## Roadmap

The monitoring the map was meant to grow into is netmap 1.0 (above, design in [docs/paths.md](docs/paths.md)).
Older ideas: [docs/roadmap.md](docs/roadmap.md).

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

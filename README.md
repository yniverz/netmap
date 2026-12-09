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
| `NETMAP_SYNC_INTERVAL` | `60s` | how often NetBird (and Proxmox) are read (min. 10s) |
| `NETMAP_PROXMOX` / `_FILE` | – | optional Proxmox clusters to read, see below |
| `NETMAP_PROXMOX_PROXY` | – | e.g. `socks5://netbird:1080` – reach the clusters through a NetBird sidecar |
| `NETMAP_MONITOR` | `on` | `off` disables the checks |
| `NETMAP_LOCAL_NETS` | – | CIDRs netmap reaches itself (LANs, and the mesh range if it is a NetBird peer), e.g. `10.10.0.0/16,100.64.0.0/16` |
| `NETMAP_PROBES` / `_FILE` | – | probes allowed to report: `name=token;name2=token2` (tokens ≥ 24 characters) |
| `NETMAP_PROBES_MIRROR` | – | probes (by name, comma-separated) that also repeat netmap's public and mesh checks – a second vantage point, see below |
| `NETMAP_TELEGRAM_TOKEN` / `_FILE` | – | Telegram bot token for alerts (like Uptime Kuma's Telegram notification) |
| `NETMAP_TELEGRAM_CHAT` | – | chat ID the bot writes to |
| `NETMAP_PUBLIC_URL` | – | netmap's address, for links in alert messages (each line opens its check with the incident shaded; group incidents open in the incidents tab) |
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

## Monitoring

netmap checks what it draws – no separate monitoring configuration:

* every **NetBird peer** (ping of its mesh IP; peers NetBird reports offline show as *offline*, not as an alarm),
* every box with an **address** (Proxmox guests, hosts, devices: ping), every **service chip** (TCP connect),
* every **reverse-proxy service**, in three layers (see below),
* the **public address** of every site and server, from where NetBird sees its peers connect (a site's NAT
  address shared by its gateways, a VPS's own address; laptops and phones left out) – follows address changes,
  named after the site; one that never answered (ICMP blocked) stays unknown and doesn't alert,
* the **public DNS name** of a site or server when the overlay gives one (`public_name`): it has to point at an
  address NetBird sees the peers connect from (every 2 minutes, through the public resolvers; degraded at once,
  an alert only after 30 minutes – dynamic DNS takes a while). A site whose peers connect over the LAN gets its
  public-address check from the name instead,
* extra targets from the overlay's `checks:` (e.g. a DDNS name, public resolvers).

Pings are SmokePing-style bursts (5 echoes every minute, 1 s apart – routers often answer pings to their own
address only about once a second, so faster bursts would show loss that isn't there) stored as min / median / max / loss in fixed-size
round-robin files: 1 min for 2 days, 5 min for 180 days, 1 h for 5 years, 1 day for 20 years (~2.5 MB per check).
Each box gets a status dot; the details panel shows the graphs; the *Status* tab lists every check, problems first.

Every pinged target is also **traced every 2 minutes** (configurable, 1–60 min) (ICMP with rising TTL, hop names via reverse DNS). The route
history keeps only changes; a new route has to be seen twice in a row before it counts (load-balanced paths would
flap otherwise). On Linux traceroute needs no privileges either (unprivileged ICMP socket + `IP_RECVERR`, like
`tracepath`); `netmap trace <host>` and `netmap ping <host>` run one measurement from the command line.

**Reverse-proxy services in three layers** – all derived from NetBird's service list, nothing to configure:

* **front door** – the proxy cluster's public path, once per cluster, every minute, through one of its services
  that the proxy answers itself (an SSO-protected one: the login redirect never touches a backend);
* **backend** – every service target, requested directly from netmap the way the proxy would (same Host header,
  backend certificate not verified, no secrets sent), every minute; any answer below 500 means the app answers
  (a 401/403 without the proxy's headers still does). Only where netmap may reach it: its own networks, or – when
  netmap runs on a NetBird peer – a NetBird policy that lets its peer reach the target on that port. Targets it
  may not reach are listed as "not checked directly" with the reason; a target that has never answered netmap
  (a host firewall NetBird doesn't know about) shows as unknown and never alerts until it has answered once;
* **end to end** – every domain through the whole public path every 2 minutes (every minute while it fails):
  the certificate (degraded 14 days before expiry) and "this service works in the proxy". Its alerts wait while
  its front door or backend is down – that one was reported already.

Port checks of map boxes (service chips) that a backend check covers are dropped. A service can be left out
completely with the overlay hint `monitor: false`.

**L4 services** (NetBird proxy services in mode `tcp`/`tls`/`udp`: plain port relays on `listen_port`) have no
domain to request. NetBird doesn't say where a proxy instance runs, so the overlay marks the box(es) running an
instance of a cluster with `proxy_cluster: <cluster>`; every such instance gets a **port** check of each of the
cluster's L4 services, every minute. It is run by whoever the service's allowed source ranges admit – netmap
itself on its own LAN (or through a NetBird route when a policy allows it and a range holds the instance's address:
the routing peer masquerades to its address there), otherwise a probe sitting in the instance's network (no
NetBird policy needed). For
TCP the connection is held open for 3 s: the proxy accepts first, then connects to the backend through the mesh
and closes the client when it can't, so a connection that stays open means the relay works (a backend that
silently drops packets only shows after the proxy's 30 s dial timeout – the backend check covers that). TLS
ports (routed by SNI) are only checked for answering; UDP isn't checked. The targets get a backend check (TCP
connect) like HTTP services; the port check's alerts wait while the backend is down.

**The path under the tunnel** – inside NetBird every peer is one hop away, so a peer's traceroute says little. When
netmap runs on a NetBird peer, it can also trace the *internet* path the tunnel takes: give it the output of
`netbird status --json` as a file (`NETMAP_NETBIRD_STATUS`) – the container can't ask the daemon itself, a small host
timer writes it every 30 s (`examples/netbird-status/`: script, service, timer; mount `/var/lib/netmap-nbstatus`
read-only). For every peer with a tunnel netmap then traces to the peer's endpoint (its public address for a direct
P2P connection, IPv4 or IPv6) or, for a relayed connection, to the relay – only that half is visible from here. The
target follows the endpoint, so a laptop that moves gets its new path traced right away; these paths are history in
the check's route section (with the connection type and ICE candidates), never route-change alerts. Peers without
a tunnel right now (lazy/idle, away) are not traced; a status file older than 3 minutes stops the traces.

**Alerts** – Kuma-style down/up with retries (down after 3 failed checks, up after 2 good ones), latency jumps
against each check's own normal level (median of the last 24 h, once a check has 3 h of history: alert above
2× normal and +20 ms – +100 ms for HTTPS checks – for 3 minutes),
packet loss (≥ 20 % over 5 measurements), confirmed route changes, certificates expiring within 14 days, NetBird
peers going offline (an offline peer is not reported as down). Every alert is kept in an event log; each kind can be sent to **Telegram**, several events are
bundled into one message. All thresholds, the kinds to send and overrides (mute for a while, never/normal notify,
own latency margin, latency or route alerts off) are set in the monitoring view – for one check or a whole folder
(a site or a host: every check in it), and for all checkers or only what one checker sees ("seen from": a device in a
probe's own LAN answers that probe far faster than netmap, so it can get its own margin there, or no latency alerts
from netmap at all). The most specific setting wins: site folder, host folder, the check – each first for all
checkers, then for one. The normal level itself is always learned per check and checker.

**States** – *up*: the last check answered (a single lost echo is noise, not a state change). *degraded*: reachable,
but the last check failed completely (not yet down), latency or loss is alerting, or a certificate expires soon.
*down*: no answer for 3 checks in a row (ping: every echo lost; TCP: no connection; HTTPS: no response or HTTP 5xx);
up again after 2 good ones. *offline*: NetBird reports the peer disconnected – not an outage, no down alert.
*unknown*: no result for 3 intervals.

**Anomalies and patterns** – every 5 minutes each check's latency level (median) and spread (the smoke: how far
the slow echoes are above the median) are compared with its own last 24 hours *and* with the same time of day on
the previous 7 days, using robust statistics (median + MAD) plus floors for what is worth a look at all: a latency move of at
least 1 ms and 30 % (HTTPS 30 ms), extra spread of at least 3 ms (TCP 5 ms, HTTPS 50 ms) and half the check's
latency – a few echoes 2–4 ms slow on a steady 5 ms line are statistically odd but not news. Only what is
unusual against both counts (for jitter also: slow echoes in at least 3 of a window's 5 minutes, so a few stray
echoes don't), and only after 15 minutes – so a nightly backup is normal at its time once it has been
seen on a few days, while the same jitter at noon is reported ("unusual jitter", "unusual latency"). An incident
of that kind can be marked "this is expected… every day / every <weekday>" to make it a **known pattern** at
once; netmap also learns one by itself when the same deviation shows up at the same time on 3 days. Known patterns
don't alert; each occurrence is watched instead, and one that is missing, much longer or shorter than usual, or
starts late is an incident ("pattern changed"). Sensitivity (off/low/normal/high), the patterns and a per-check
opt-out are in the monitoring view. Set `NETMAP_TZ` (e.g. `Europe/Berlin`) so daily patterns follow local time.

**Name resolution** – `NETMAP_DNS` (e.g. `1.1.1.1,1.0.0.1`) makes the checks resolve names through these public
resolvers first, so they measure what an outside visitor gets – independent of local DNS overrides (split DNS,
router entries). Names the public resolvers don't know (NXDOMAIN) fall back to the system resolver (local-only
names); an unreachable public resolver does *not* fall back – that is a real outside problem and is reported.
netmap's own API connections (NetBird, Proxmox) always use the system resolver. After such a change of path,
"Normal level → restart from now" in the settings makes the detectors learn the new level instead of alerting.

**Many checks at once** – when several checks (default 3, configurable) are unusual in the same 5-minute window,
one incident opens right away, even for an event too short for the per-check rule: a full uplink, a failing line, a
busy router. It names the sites involved and the deepest route hop most of the affected checks share, collects all
checks that join while it lasts, and holds back their own notifications meanwhile.

**Incidents** – the event log is paired into incidents (down → up, latency → back to normal, …): what is going on
now with its duration so far, and past incidents with start, end and duration, grouped by day. Incidents of the
same kind that started and ended together are folded into one row, and incidents that began within minutes of
each other and touch the same place form one **event** ("Lake unreachable – 12 down, 47 route changes"): the same
site for their target (a web service counts for the site of its backend) or the site of the probe that saw them – a
probe that loses its own uplink sees every route change. Long incidents only pull others in around their start. Each
event gets one analysis when the analyst runs. The raw event log is still there.

**The monitoring view** (`/monitor`, linked from the map) is separate from the topology: an overview of open
problems and recent events, a filterable list of every check with sparklines and 24 h uptime – in folders taken
from the map (site › host, web services by domain, extra checks under "Internet"; nothing to configure) – clicking a folder's status summary shows all its checks at once (their medians on top of each other and one chart per check) – and per
check a jitter chart (how far the slowest echo was above the median, the typical scatter, the usual level) and large latency charts drawn like SmokePing (the spread of all pings as grey smoke, the median coloured by packet
loss, plus median/min/max/std dev/loss figures) and loss charts from 3 hours to 5 years, uptime for 1/7/30 days, a comparison of several
checks, the current route and its history, its events and its settings.

**Watching the watcher** – `GET /healthz/monitor` answers `ok` (200) only while the NetBird map syncs, checks are
being measured and the last notification went out; otherwise 503 with short reasons (nothing about the network).
Like `/healthz` it needs no proxy key, so an external uptime service can watch it: let that one path past your SSO
proxy.

**Who checks what:** addresses inside `NETMAP_LOCAL_NETS` and public addresses are checked by netmap itself.
Everything else goes to **probes**: the same binary in probe mode, placed in another network. A probe fetches its
tasks from the server and posts results back over HTTPS with its token – it needs no inbound port:

```sh
NETMAP_SERVER=https://netmap.example.com NETMAP_PROBE_TOKEN_FILE=/etc/netmap/probe.token netmap probe
```

Allow `/api/probe/` past your SSO proxy (it is authenticated by the probe token, not by the proxy key).
Pinging needs no root: in a container add `sysctls: {net.ipv4.ping_group_range: "0 2147483647"}`
(with host networking set the same sysctl on the host), or give the process `CAP_NET_RAW`. Ping and traceroute
need Linux. To ping NetBird peers the probe host must itself be a NetBird peer in kernel mode (a netstack /
userspace client can't send ICMP) with a policy that allows ICMP to the peers.

**Mirror probes – a second vantage point.** A probe named in `NETMAP_PROBES_MIRROR` also repeats what makes sense
from somewhere else: public addresses, domains (front door and end to end), DNS names (`public_name`), extra checks
with public targets, the mesh pings to NetBird peers and the pings of LAN hosts in every site (through that site's
routing peers – give the probe's peer an ICMP-only policy to the LAN resources and leave its client routes on), all
with their traceroutes. In the networks the probe sits in itself (set `NETMAP_LOCAL_NETS` on the probe, it reports
them) it repeats everything, ports and service backends included; TCP/HTTP to other sites' LANs stays with netmap
(that would need a NetBird policy per backend). A service backend netmap itself may not reach but a probe sits
next to is handed to that probe – no NetBird policy needed for it. Each copy runs half an interval after netmap's own run (routers often answer only
about one ping per second to their own address, so two bursts at once would look like loss) and keeps its own
history, alerts and incidents. In the monitoring view **Seen from** switches overview and checks list between netmap
and each mirror; a check's detail shows how every checker sees it and switches with one click – the quickest way to
tell whether a problem is the target or the path from netmap. The map keeps showing netmap's view (a probe's state
is noted next to each check). Alerts say what the others see ("… is down – also seen from fra" / "fra still reaches
it"); a second message that would only repeat that is not sent. A probe that stops reporting for 10 minutes is an
incident of its own ("probe fra stopped reporting"). If netmap's own site loses its internet connection, a probe
can't report either – watch `/healthz/monitor` from outside for that.

## Incident analysis (optional)

A language model can explain what most likely caused an incident – a self-hosted one (Ollama or any
OpenAI-compatible endpoint) or Claude Code through a small worker. netmap gathers the evidence (measurements,
route changes, other incidents, NetBird activity log, Proxmox tasks), scrubs secrets, can replace every name and
address with a token before it leaves, and shows the answer under the incident. The model gets no tools.
See [docs/analyst.md](docs/analyst.md).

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

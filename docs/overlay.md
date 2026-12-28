# Overlay reference

The overlay is a YAML file (`NETMAP_OVERLAY`), or the same YAML in the environment variable `NETMAP_OVERLAY_YAML`
– e.g. inline in a compose file:

```yaml
    environment:
      NETMAP_OVERLAY_YAML: |
        title: my network
        map: …
```

Unknown keys are errors (typos show up as a finding instead of being ignored). A broken
file never blanks the map: netmap keeps the last good version and shows the error under *Findings*.

```yaml
title: my network          # page title
internet: internet         # id of the box where exit-node traffic leaves (optional)
map: <box>                 # the layout tree
links: [[a, b], …]         # underlay lines (a box with 3+ links becomes a bus, see below)
services: {…}              # reverse-proxy paths
flows: [ … ]               # traffic NetBird doesn't describe
extend: {…}                # additions to boxes netmap generates (Proxmox nodes and guests)
checks: [ … ]              # extra measurements (see Monitoring)
```

## Boxes

| Key | Meaning |
|---|---|
| `id` | Unique id, used by `links`, `flows`, `services`. Optional; defaults to the peer name or label. |
| `label`, `sub`, `note` | Title, second line, tooltip/detail text. |
| `children` | Boxes inside this one. |
| `dir` | `column` (default) or `row` – how the children are arranged. |
| `style` | For boxes with children: `site` (dashed outline), `host` (solid), `lan` (tinted dotted area – a LAN/VLAN or any logical group, e.g. the guests of an HA cluster that can run on any node), `plain` (invisible). A box with children and no label is `plain`. |
| `kind` | For leaves: `device` (default), `service` (small chip), `external` (dashed), `subnet` (dashed, transparent), `router`, `proxy` (the NetBird proxy's embedded peer). |
| `peer` | The NetBird peer with this **name**. The box shows its mesh IP, groups and online state. A peer box may have children (e.g. services running on it). |
| `address` | NetBird resources with this address (`10.0.0.5` or `10.0.0.5/32`) are drawn here; DNS records and service targets with this host point here. |
| `resources` | NetBird resources (by name or address) this box stands for. Works on containers too: give a site `resources: [site-lan]` and a nested `style: lan` area `resources: [servers-vlan]`, and policy paths end at that area; peers whose LAN address lies in the subnet are auto-placed inside it. |
| `endpoints` | `"host:port"` or `"host"` – reverse-proxy targets **and policy ports** that land here. More specific than `address`, so one container on a Docker host can get its own chip: a policy "UDP 10000 to 10.0.0.5" then points at the box with endpoint `10.0.0.5:10000` instead of the whole host. Port 0 in NetBird means the protocol default (443/80). Rules without ports ("all") keep pointing at the host. |
| `proxmox` | Name of a `NETMAP_PROXMOX` cluster: this box becomes the cluster – its nodes (each with the guests pinned to it) and an *HA guests* area, read live. A cluster with one node and no HA is drawn as that node. |
| `chips` | `true`: add a small box for every port that reverse-proxy services or port policies reach on this box (e.g. one per container on a Docker host), named after the service (`wiki :3000`). Explicit `endpoints` win. |
| `hidden` | `true`: leave the box out (mostly used in `extend`). |
| `monitor` | `false`: no checks for this box (e.g. a peer that blocks inbound traffic by design). |
| `public_name` | The DNS name this site or server is reached by from outside (e.g. a dynamic DNS name). Shown on the box; netmap checks every 2 minutes that it points at an address NetBird sees the peers inside connect from (alert after 30 minutes pointing elsewhere). For a site whose peers reach NetBird over the LAN (no public address known) the name itself becomes the site's public-address check. These checks (and the derived public-address ping) are shown on the site's router box when the site has exactly one (`kind: router`), else on the first peer that connects from the address. |
| `location` | Where this site is: `"latitude, longitude"` (or `[lat, lon]`), e.g. `"52.5200, 13.4050"`. On a site under `sites:`, or on a box with `in_box:` for the site it defines (a VPS provider). The Routes / Hops map places sites at their coordinates in true proportions; sites without one are put on a ring around them. |
| `proxy_cluster` | An instance of this NetBird reverse-proxy cluster (its `NB_PROXY_DOMAIN`, as NetBird lists it in `proxy_cluster`) runs on this box, so the cluster's **L4 services** (mode `tcp`/`tls`) listen on the box's address – NetBird doesn't report where a proxy instance runs. netmap then checks each L4 service's `listen_port` on every box naming the cluster (redundant instances: several boxes, one cluster). The box needs an address (a Proxmox guest's, a host's `address:`, or a peer's mesh IP). |
| `w`, `h` | Minimum size in pixels. |
| `grow` | `false` stops the box from taking spare width in a row. |
| `gap` | Space between the children in pixels (default 10) – e.g. room between rows for underlay lines. |

Layout rules: children of a column are stretched to its width; containers in a row are stretched to the row's
height, leaves keep theirs; spare width in a row is shared by the children that may grow.

Everything NetBird knows but the overlay doesn't place still appears, and is listed under *Findings*. Peers are
placed by rule where possible:

1. a **routing peer** goes into the site that holds most of its network's resources;
2. any other peer whose **local interface address** (reported by its NetBird client) lies in a subnet resource goes
   into that subnet's site (most specific subnet wins) – note that laptops land wherever they are right now;
3. when the network itself isn't on the map, both go into a *&lt;network&gt; (auto)* box together with the network's
   unplaced resources;
4. everything else goes into *Unplaced peers*.

The details panel says why a peer was placed automatically; give it a box in the overlay to fix its spot.

## Services

```yaml
services:
  entry:                       # public path to the proxy: [from, to, style]
    - [internet, edge-proxy, public]
    - [edge-proxy, nb-traefik, mesh]
  mesh_entry: nb-traefik       # where mesh peers connect when they reach services directly
  proxy: nb-proxy              # box of the proxy's embedded peer – targets are drawn from here
  hints:                       # per domain; NetBird can't tell what's behind a target
    app.example.com:
      then: [backend-a, backend-b]   # extra hops after the target (e.g. a load balancer)
      note: free text shown in the details
    autoconfig.example.com:
      monitor: false                 # stays on the map, but no HTTPS check
    agent.site.proxy.example.com:
      used_by: [host-a, host-b]      # L4 service: its clients (draws them as the flow's sources)
```

From the proxy, targets are drawn through the routing peers of the target's network (or directly to a peer, or
straight out for `direct_upstream` targets). `then` continues from the target's box, also for `direct_upstream`
targets; a target that is itself listed in `then` gets no extra hops. Private services skip the public `entry`. When
peers are in focus, their direct path to `mesh_entry` is drawn too.

**L4 services** (mode `tcp`/`udp`/`tls`) get a derived flow each (one per proxy cluster and target host, ports in
the name, listed with the overlay's flows): clients → every proxy instance of the cluster (the boxes marked
`proxy_cluster`, `lan`) → the target (`mesh`). The clients are the networks the service's allowed source ranges
stand for (the subnet resource with that range, or the narrowest one holding it) – or, with the hint `used_by`,
those boxes (NetBird can't know which hosts really use a port). No hand-written flow is needed for them.

## Flows

```yaml
flows:
  - name: Mail port forward
    note: router forwards 25/993 to the mail server
    hops:
      - [internet, router, public]
      - [router, mail, lan]
```

Hop styles: `mesh` (solid, animated), `lan` (dashed), `public` (dotted), `tunnel` (dash-dot).

## Links (underlay)

`links` are physical / WAN lines, shown with *underlay*. A box that has three or more links (typically the
internet) is drawn as a **bus**: one horizontal line in the free band below its row, with vertical drops to every
linked box – the classic network-diagram look. Give that band some room with `gap` on the container holding the
rows. Other links are drawn straight.

## Checking an overlay

`netmap validate overlay.yaml` parses the file with the same strict rules the server uses and prints the first error.

## Extend

Boxes netmap generates itself (Proxmox nodes and guests) can't be written in `map`, but `extend` adds to them,
keyed by the guest's or node's name (or the VMID):

```yaml
extend:
  docker-host:
    chips: true                      # a chip per service port on it
    children:
      - {peer: app-sidecar}          # e.g. NetBird sidecars of containers
  mail-vm: {address: 10.10.0.25}     # a VM without guest agent: Proxmox can't tell its address
  old-test-vm: {hidden: true}
```

Any box field works (`label`, `sub`, `note`, `address`, `endpoints`, `chips`, `children`, `hidden`, …).

## Checks

Extra measurements on top of what netmap derives from the map:

```yaml
checks:
  - name: Site B public address
    kind: ping              # ping | tcp | http
    target: site-b.example.com
    box: site-b-router      # whose status dot it colours (optional)
  - name: Site C public (ICMP blocked)
    kind: tcp
    target: site-c.example.com
    port: 443
    runner: probe           # server (default) | probe
    interval: 60            # seconds
```

## Lean format

**Router places** (Geo route map): `hop_locations:` maps an address, a prefix or a reverse-DNS name pattern
(`"*.transit.example"`) to a city from netmap's table (`Frankfurt`, `fra`) or to `"<name> <latitude>, <longitude>"`.
It wins over everything netmap works out and is not checked against round-trip times.

```yaml
hop_locations:
  "*.edge.transit.example": Amsterdam
  203.0.113.0/24: "Somewhere 50.11, 8.68"
```

A top-level `sites:` (or `hosts_outside_netbird:`) key switches to the lean format: no layout, no placement netmap can work out
itself. It is expanded with the live data every time the map is built:

* a **site** is a NetBird network: its broadest subnet resource is the site, narrower subnets inside it become LAN
  areas;
* **hosts** listed here, **Proxmox clusters** (where most of their nodes are) and guests land in the site / LAN area
  whose range holds their address; hosts outside every site go to the top row (`in_box:` puts several in one box);
* routing peers sit in their network's site; peers that run a client OS (macOS, iOS, Android, Windows) are
  **Roaming clients** – unless they are in a site right now: a LAN address in its range *and* connecting from the
  same public address as the site's routing peers (or from inside the site, when management runs there). Private
  ranges repeat everywhere, so the address alone isn't enough – a café on 192.168.4.x is not your site with
  192.168.4.0/24. They move back when they leave. Other peers netmap can't place show up as unplaced, with a
  finding;
* every site (through its router, if one is listed) and every top-row box hangs off `internet`;
* NetBird **host resources** that nothing else stands for (no listed host, Proxmox guest or node, no extend address)
  become boxes in their site, named after the resource – list one under `hosts_outside_netbird:` only for a note or another label;
* boxes that are the target of reverse-proxy services on two or more ports get port chips.

netmap 1.0 also derives some keys from its probes when they are missing (see `docs/paths.md`, "What netmap learns by
itself"): site routers, guest addresses, `public_entry`, `public_check`, `roles` for guests not started at boot,
`continues_to` for detour targets, and extra checks of the NetBird endpoints and of mail servers. Write them only to
override what is learned.

The arrangement is fixed: external boxes in the top row, then the sites in file order, then the roaming clients.

```yaml
title: my network
sites:                                            # name: { netbird_network: <NetBird network> } – order = order on the map
  Home:   { netbird_network: home-net, public_name: home.dyn.example.com }  # public_name: optional, see the box fields
  Office: { netbird_network: office-net }

hosts_outside_netbird:                            # things neither NetBird nor Proxmox knows, by id
  router: { label: Router, address: 10.10.0.1, kind: router }
  nas:    { label: NAS, address: 10.10.4.20, note: "file server" }
  shop:   { label: Shop, address: 203.0.113.7, in_box: Hosting }  # outside every site → top row, box "Hosting"
  ext-router: { label: router, in_site: Office, kind: router }  # no address → site given

add_to_known_boxes:                               # additions to boxes netmap already knows (Proxmox guests, NetBird peers), by name
  vps:                                            # a peer outside every NetBird network: its own top-row box
    in_box: Cloud
    public_name: vps.example.com                  # optional: the name it is reached by from outside (DNS check)
    services_inside: [traefik, frps]              # services running inside it, addressed as vps/traefik
  apps:                                           # a Proxmox guest
    services_inside: ["web :8080"]                # "name :port" in a box with a known address = that host:port
    peers_inside: [sidecar]                       # NetBird peers running inside it
  gateway:
    services_inside: [traefik, proxy]
    netbird_proxy: proxy                          # which of its services is the NetBird reverse proxy
  vm-without-agent: { address: 10.10.4.30 }
  office-proxy: { proxy_cluster: office.proxy.example.com }  # runs that NetBird proxy cluster: its L4 ports are checked here

peers_without_ping: [sidecar]                     # peers that can never answer a ping

public_entry:                                     # how the public reaches the reverse proxy
  path: [internet, vps/traefik, gateway/traefik]  # first hop public, then mesh
  mesh_direct_to: gateway/traefik                 # where mesh peers connect directly

service_hints:                                    # per domain: continues_to = boxes behind the target, note, monitor: false,
  www.example.com: { continues_to: [apps/web :8080], note: "served by the web part" }   # used_by = clients of an L4 service
  phone.example.com: { backend_check: false }     # its backend lets only the proxy in: no direct check, end to end stays
  agent.office.proxy.example.com: { used_by: [nas, apps] }

traffic_outside_netbird:                          # traffic outside NetBird: "from → to (kind)"; a side may be "[a, b]"
  Mail forward:
    - internet → router (public)
    - router → nas (lan)

extra_checks:                                     # kind target as "name" [at box]
  - ping 203.0.113.7 as "Shop" at shop
  - tcp office.example.com:443 as "Office public" at Office
  - http https://status.example.com/ as "Status page"
```

References everywhere: an id from `hosts_outside_netbird`, a peer or guest name, a site name, `box/part`, `box :port` (a port chip)
or `internet`. Kinds of hops: `public`, `lan`, `mesh`, `tunnel` (default `mesh`). A check's name is part of its id
(its history) – rename on purpose only. Unknown keys are errors, as in the full format.

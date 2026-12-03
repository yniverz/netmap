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
```

From the proxy, targets are drawn through the routing peers of the target's network (or directly to a peer, or
straight out for `direct_upstream` targets). Private services skip the public `entry`. When peers are in focus,
their direct path to `mesh_entry` is drawn too.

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

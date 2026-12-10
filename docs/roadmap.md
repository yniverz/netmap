# Roadmap

> **Superseded in 1.0** by path-oriented monitoring – see [paths.md](paths.md). Kept for the history of 0.x.

**Done in 0.3.0:** checks derived from the map, SmokePing-style ping bursts, TCP and HTTPS checks, round-robin
storage (1 min / 5 min / 1 h / 1 day), status dots, graphs, the Status view, and probe mode. **Done in 0.4.0:** traceroute + route history,
alerts (down/up, latency jumps, loss, route changes, certificates, peers offline) with an event log and Telegram, and
the separate monitoring view. **Next:** latency colours on the map's lines, probe release binaries, more notifiers.

netmap 0.1 draws what is *configured*. The next steps add what is *happening*, on the same map, so it can
replace a separate latency monitor (SmokePing-style) and a separate uptime checker.

## 1. Checks derived from the model

Every object on the map already implies something to check – no separate monitor configuration:

| Object | Check |
|---|---|
| peer | NetBird online state (free, from the API), ICMP to its mesh IP |
| host resource | ICMP / TCP to its address through the mesh |
| reverse-proxy service | HTTPS request to the domain (status, latency, certificate expiry), from outside and through the mesh |
| site | ICMP / TCP to its public address, traceroute to it |
| overlay box with `address` | ICMP |

The overlay gets an optional `checks:` section for extras (TCP ports, DNS answers, HTTP bodies) and to switch
derived checks off.

## 2. Measurements

* **Latency like SmokePing**: a burst of pings per target every few minutes; store min / median / max / loss and
  the spread, draw the familiar smoke graph (median line, shaded spread, loss colour).
* **Route history**: traceroute every few minutes, store the path (hop addresses + names), mark route changes
  on the graph and show the current path on the map.
* **Uptime**: state changes with timestamps, uptime percentages, response time per check.
* **Storage**: one SQLite file with tiered downsampling (raw for days, 5-minute for months, hourly/daily for
  years), so history stays small.

## 3. Where checks run from

* **netmap itself** (no agents): it needs to reach the mesh. Plan: run netmap as a NetBird peer in kernel mode
  (its own container with `NET_ADMIN` + `/dev/net/tun`, or host networking on a peer) – a userspace/netstack
  sidecar with SOCKS5 can't carry ICMP or traceroute. Policies then decide what it may measure, which is itself
  visible on the map.
* **Probes**: the same binary in `netmap probe` mode, placed in another network (another site, a VPS, a phone
  hotspot). A probe runs the checks the server assigns to it and sends results back over HTTPS with its own token;
  it needs no inbound port. Results are tagged by probe, so the map can show "reachable from Frankfurt, not from
  home".
* No agents on the monitored hosts.

## 4. On the map

* Status colour on every box (up / degraded / down / unknown), a dot per probe.
* Links coloured by latency/loss; broken paths drawn red along the hops the policy view already computes.
* Graphs in the detail panel (latency, loss, uptime), a *Status* view listing everything that's down.
* Alerts (Telegram, webhook, e-mail) on state changes, with flap damping and maintenance windows.

## Later

* Diff between two snapshots ("what changed in the policies since last week").
* Layout editing in the browser (drag to reorder, written back to the overlay).

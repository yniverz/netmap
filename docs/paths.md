# netmap 1.0 – path-oriented monitoring

netmap 0.x pinged everything it could reach and judged every check on its own. 1.0 measures **paths between
places** from probes placed in every site and works out **which part of the network explains what fails** – one
problem per cause instead of one alert per check.

## Roles

- **Core** (`netmap`): reads NetBird + Proxmox, builds the topology, plans every probe's checks, stores results,
  runs the diagnosis, sends notifications and serves the UI. It also runs a built-in probe for its own site.
- **Probe** (`netmap probe`): runs the checks the core assigns and reports back. Probes of one site form a
  **probe group**: they run the same checks (staggered) and are independent witnesses of that site.
- Probes listen on one TCP port (`NETMAP_PEER_LISTEN`, default `:8471`) on their mesh address: the core hands
  out tasks and takes results there, and probes ask each other about the core there (watchdog). The core also
  listens on that port; the public URL stays as a fallback for reports.

## Topology

Built from the map model (NetBird networks → sites, Proxmox, overlay):

| Thing | Comes from |
|---|---|
| Site | a site container of the map (NetBird network or overlay `in_box` site such as a VPS provider) |
| Probe group | probes configured with that site (`NETMAP_PROBES=name@Site=token,…`) |
| Hosts | boxes with an address in the site; role `infra` (default), `intermittent` (may be off), `client` (never judged) |
| Gateways | routing peers of the site's NetBird network |
| Router | overlay `hosts_outside_netbird` (`kind: router`), else learned: the default gateway the site's probes share |
| Public address | where NetBird sees the site's peers connect from (notices a reconnect within seconds), else what the site's probes see (every 3 min), else `public_name` |
| Proxy clusters | reverse-proxy services' `cluster` + boxes marked `netbird_proxy` / `proxy_cluster` |
| Services | reverse-proxy services; targets → backend host + port → its site; a detour target's `X-Detour-Target` header = where it continues to |
| Public entry | overlay `public_entry.path`, else learned: internet → the peer the service names resolve to → the NetBird proxy's box |

Roles: NetBird peers with a desktop/mobile OS or placed as roaming are `client`; Proxmox guests that are stopped
are `off` (not down); guests that are neither started at boot nor HA-managed are `intermittent`; overlay `roles:`
overrides (`name: intermittent`).

## What netmap learns by itself

Probes send a small report with every task request (`internal/facts`): their default gateway, their neighbour table
(after a light sweep of their own subnet every 15 min), their public address (Cloudflare's trace page, every 10 min)
and the NetBird endpoints their client uses (a root job writes `netbird status --json`'s endpoints to
`/run/netmap-probe/netbird.json` – the daemon tells only root). From that and from its own results the core derives,
wherever the overlay is silent:

* **site routers** (default gateway inside the site's range) and **VM addresses** (a guest's MAC from its Proxmox
  config in a probe's neighbour table);
* **which box runs a proxy cluster's instance**, when the NetBird server offers `GET /api/proxy-instances` (the
  netmap author's NetBird fork does): the instance's host address → the box with that address;
* **checks of the NetBird endpoints** (management `/api/instance`, signal, relays) from every probe, placed at the peer
  their name resolves to;
* **mail checks**: a service zone's MX that resolves to a site's public address gets SMTP (and SMTPS / submission /
  IMAPS when open) checks from the other sites;
* **the provider's first router** per site: the first public hop that **all** of the site's traceroutes to the anchors
  pass (a hop on one route only is a backbone router toward that destination) and that answers pings (only the first
  three public hops, never the destination; none of them answering pings = no such check), pinged by the site's probes (component `isp:<site>`); it
  votes only together with the internet paths – a router that stops answering while the internet works from the same
  probe ignores pings, it is not down;
* **the HTTPS port of entry hosts** inside a site (component `entry:<host>`);
* **how to test a public address**: ping first; ten unanswered tries from every probe → TCP 443 → TCP 80; a way
  that worked once is kept;
* **backends that are unreachable by design**: a backend check that never answered in 30 tries while its service works
  end to end is dropped (shown in `/api/v1/learned`).

A check that measures the same thing under a new id (an overlay entry replaced by a derived one) keeps its history;
one that keeps its id but gets another kind, port or target starts afresh. `GET /api/v1/learned` shows the facts, the derived entries and the
DNS answers they rest on.

## Components and paths

Every check is a **path**: the ordered list of components a packet passes. Components:

| Component | Meaning |
|---|---|
| `probe:<name>` | the probe host itself |
| `lan:<site>` | the site's LAN (switching, local routing) |
| `uplink:<site>` | the site's internet connection (router + ISP access) |
| `route:<a>~<b>` | the internet path between two places (peering, transit) – `b` may be an anchor |
| `mesh:<a>~<b>` | the NetBird tunnel between two sites (P2P or relayed) |
| `gw:<site>` | routing into the site's LAN through its NetBird gateways |
| `box:<id>` | a host (also gateways, routers, proxy hosts, the edge) |
| `proxy:<cluster>` | a NetBird reverse-proxy cluster |
| `auth:<cluster>` | the NetBird SSO sign-in of that cluster (the proxy asks the management for the login redirect on every request without a session) – only on services whose "/" is behind SSO |
| `backend:<host>:<port>` | a service's backend port |
| `svc:<domain>` | the service's own configuration (routing, certificate) |
| `anchor:<ip>` | an internet reference host (1.1.1.1 …) |

Paths per probe `p` in site `s` (`t` = another site with probes):

| Check | Path |
|---|---|
| anchor ping | probe:p → lan:s → uplink:s → route:s~a → anchor:a |
| public address of `t` | probe:p → lan:s → uplink:s → route:s~t → uplink:t → box:router-t |
| mesh ping to probe `q` in `t` | probe:p → lan:s → uplink:s → route:s~t → mesh:s~t → uplink:t → lan:t → probe:q |
| same-site partner probe `q` | probe:p → lan:s → probe:q |
| routed ping into `t` (router, gateways' LAN side) | probe:p → lan:s → uplink:s → route:s~t → mesh:s~t → uplink:t → gw:t → lan:t → box |
| local host `h` | probe:p → lan:s → box:h |
| local backend of a service | probe:p → lan:s → box:h → backend:h:port |
| service end to end (public DNS) | probe → … → uplink:s → route:s~e → uplink:e → box:edge → (mesh:e~x → uplink:x → box:entry) → proxy:c → (gw:y → lan:y) → box:h → backend:h:port → svc:domain |
| service behind SSO / NetBird only | as above, but ending proxy:c → (auth:c for SSO) → svc:domain: the proxy answers itself (sign-in redirect, or 404 for a NetBird-only service on the public path), so the check vouches for nothing behind it – the backend check from inside the site covers that |
| L4 proxy port (local) | probe:p → lan:s → box:proxy-instance → proxy:c → … → backend → svc |
| extra check at a box | the generic path from `p` to that box (local, routed or public) |

The core's own reports from probes (or their silence) are a path too: probe:p → lan:s → uplink:s → route:s~b →
mesh:s~b → uplink:b → lan:b → box:core.

## Judging one path

Per (check, probe) netmap keeps the recent results and a **normal level** learned from 24 h (median of medians).

- **down**: the last 2 results failed (1 for checks slower than every 2 min).
- **loss**: windowed loss over the last 15 results ≥ 2 % above normal → degraded; < 0.5 % → normal; between = no
  vote (loss is too random to exonerate or blame on few samples).
- **latency**: the median of the last 5 results against the normal level and its usual **spread** (robust
  standard deviation of the per-period medians over 24 h). A **jump**: > normal × 1.3 + 3 ms (TCP + 5 ms, HTTP + 50 ms).
  A **level shift**: > normal + max(floor, 4 × spread), floor 1.5 ms ping / 3 ms TCP / 30 ms HTTP – a steady 8 ms
  path that moves to 13 ms is slow, a path that wanders ±2 ms is not. **Normal**: < normal + max(floor/2, 2 × spread);
  between = no vote. That tolerance is also how small a shift the path can see.
- Pings that end at a router (public addresses, router LAN addresses) don't vote on loss: routers drop echoes to
  themselves under load.
- **What a time is**: TCP and HTTP checks look names up first (public resolvers, see "What netmap learns") but time
  only the connection / request – a resolver's cache miss (+10…20 ms whenever a record's TTL runs out) is not delay
  on the path. A failed lookup still fails the check; whether names resolve right is the DNS checks' job.
- **unproven**: a check that has never succeeded (a site whose public address never answers ping) carries no
  evidence until it has.
- **silent**: a probe that hasn't reported for 3 minutes makes its checks unknown and adds a failed "probe → core"
  path. Results it buffered arrive later and are judged then.

## Diagnosis

Separately for **down**, **loss** and **latency**:

1. `F` = paths in that state, `G` = paths that are clearly fine for it (for *down*: every path that got answers;
   the probe → core report paths only vote on *down*).
2. Candidates = components on some `F` path that are on no `G` path. For latency a `G` path rules a component out
   only for `F` paths whose shift is bigger than its tolerance (an HTTP check blind to +5 ms clears nothing for a
   +5 ms shift).
3. Greedy minimal cover: pick the candidate covering most uncovered `F` paths; candidates covering exactly the same
   paths are one **suspect** with alternatives (e.g. "uplink or LAN of site X" when nothing in X can tell them apart).
4. Latency only, **slow at times**: delay that comes and goes (a busy line queueing in bursts) slows only the checks
   that probed during a burst, so other paths through the same component stay fine and rule it out. Left-over slow
   paths are therefore covered once more without that rule; a component explaining at least 3 of them from at least
   2 different checks becomes one suspect titled "Slow at times: …" (e.g. "Slow at times: Site B uplink").
5. `F` paths still unexplained become "unexplained" problems of their own (the check itself).

Problems carry their evidence: **route changes** on traceroutes through the suspect's components (or of its failing
checks) from 15 min before it began – which hop changed, from what to what – then the failing paths and the peers
NetBird shows offline in the suspect's site. Route changes alone never notify.

A **problem** = suspect + kind. It opens when the same suspect is diagnosed for 3 minutes (down), 10 minutes (loss,
latency jumps, and level shifts that coincide with a route change) or 40 minutes (a level shift alone – a nightly
backup run bumping the LAN for 20 minutes stays quiet). It notifies once, sends an update when its cause changes – an
outage also when it is narrowed or widened, a slowdown or loss only when it moved to other components (which of its
alternatives it is changes all the time); never when only its size changes – and closes after 5 minutes clear: **resolved**, or – for a latency
shift that is still there but has become the normal level (the 24 h median caught up) – **new normal**, said as such
with the route change that caused it. Problems on `client` and `intermittent` hosts are shown, never notified (unless the host's rule says so);
`off` guests are not checked.

**Retiring** (problem page, `POST /api/v1/problems/{id}/retire`): a machine or service taken out of service on
purpose. Only for an outage (down) with one cause that is a machine or service (`box:`, `backend:`, `svc:`) and no check
through it still answering – so a network outage can't be hidden by "retiring" the machine behind it. The problem
closes as "retired" (a message if it had been sent), the paths through it count as off while they fail (no problem,
nothing else blamed), and the first one that answers again ends the retirement by itself ("🟢 Back: …"). The start
page lists what is retired; `DELETE /api/v1/retired/{component}` ends it by hand. Stored as `Rule.RetiredAt`.

**Notify limits** (optional): `NETMAP_NOTIFY_LATENCY_MS` sends a latency problem only once it stayed that many ms
above normal for 5 minutes (`Problem.Held`; a smaller one opens on the page as "not notified", and is sent when it
grows past the limit and stays there); `NETMAP_NOTIFY_LOSS=off` keeps loss problems off the messages. Outages and
certificates are always sent. Problems below these limits are not shown while pending – only once they open
(`Problem.Quiet` says why), and end without a "Resolved" message. A problem's size is the (lower) median of its paths'
extra ms, from ping/TCP paths when it has any: an HTTP check also carries the server's time – a sign-in hanging for
seconds would otherwise make a +20 ms uplink problem look like +2000 ms.

## Core watchdog

Probes ask the core for tasks every minute. A probe that can't reach the core (mesh and public URL) for
3 minutes asks the other probes (`GET /peer`). When probes from **at least two sites** (itself included) have
lost the core, the alphabetically first of them sends **one** notification with what they see (which probes and
sites they still reach), and "core back" when it returns. The core hands probes the notifier settings while it is
alive; probes keep them on disk (mode 600). A single probe losing the core is that probe's problem – the core
reports it as silent.

## UI

- **Sites** (start page): sites around the internet with their uplinks, the site × site path matrix (cell = worst
  of underlay / mesh / routed; colours follow problems: a degraded or down path counts only while an open problem blames
  a component on it, "pending" (muted) while only a pending one does – `Layer.live` keeps the measured state), open problems with evidence, probes and their last contact. The suspect of a
  problem is highlighted on the map, affected paths outlined.
- **Site**: uplink → router → gateways / proxy instances / probes → hosts grouped by role, services hosted there, and
  the site's **quality** (`/api/v1/site-quality?site=&scope=&range=`): every path that starts at the site, ends there
  or passes its uplink / LAN (scopes all / from here / to here / inside; hosts that may be off left out) folded into
  one SmokePing-style series. Per time slot: the smoke = 10th–90th percentile of the latency paths' (ping, TCP, DNS)
  delay above their own normal (10th percentile of their medians over the range, at least 36 h), the line = the
  median, coloured by the share of paths **not fine** – no answer, ≥ 10 % loss (except router pings), or a jump above
  normal by the judge's coarse rule (a single minute scatters more than the levels the diagnosis compares). Quality =
  share of path-slots that were fine, over the range and over the last 5 minutes. Problems at the site are bands.
- **Path**: a check's component chain coloured by state, latency/loss chart, traceroute history.
- **Checks / Services**: every target in a list (probes as dots, 24 h sparkline + uptime) and one in full – per probe
  or all probes at once; services add their backend and the verdict (service / proxy / path).
- **Geo** (first of the route buttons): the same traceroutes on a real map (country outlines: Natural Earth via
  world-atlas, embedded as `basemap.js`). Every router is placed by city (`GET /api/v1/geo`, see "Where routers are"),
  routers of one city are one stop, sites at their `location`, internet targets as a pill beside the stop that
  answered them (anycast; it keeps its side while zooming unless another is clearly better); at an open city it sits where its routes
  leave from: the average position of those routers – the middle when they are all around the ring, just outside the
  ring when they are all on one side; ring positions scale with the zoom, so it glides instead of jumping. Zoom is semantic: the map scales, markers and labels don't, so bunched stops pull apart;
  a city opens into a ring of its routers once the ring is big enough to read; the ring is part of the map (22 % of
  the gap to the nearest other city or site), so it grows and shrinks with the zoom and folds back into one stop; routers
  with an outside link take the ring slots facing the stops they link to (first router of a route toward the stop
  before, last toward the stop after), routers inside the chain fill the rest next to their chain neighbours (slot
  assignment by swapping, shortest links), and the lanes run router to router. A light latitude / longitude grid (finer as you zoom) helps orientation. A click
  on a city or bundle zooms to it and pins its routes. Dashed lanes ran only via routers of unknown place. Under the
  map: routes that now run through a city they didn't before (an earlier trace without any placed city doesn't count) (`RouteView.prev` = the route before the last change), routers the
  name says are somewhere they can't be (speed of light), names without a place, the language model's state.
- **Routes / Hops** (buttons on the site map): the probes' latest traceroutes as one transit-map style graph (networks
  or every router), sites at their `location`, coloured lanes per start site, bridges where links cross without
  meeting, arrows in the direction the routes run (a lane used both ways gets arrows both ways); hover follows routes,
  a click on a site or stop keeps them highlighted (hover rests) until a click elsewhere or on it again; pinch or
  ctrl + scroll zooms inside the map, drag or scroll moves it, + / − / fit buttons.
- **Problem** (`#problem=<id>`, `GET /api/v1/problem-view?id=`): the cause as chips (linked to the site / host), one
  chart of every failing path from before it began to its end – ms above each path's normal level (latency; the scale
  fits most paths, one far above is clipped and marked ▲), loss % (loss) or answered / no answer (down) – with the
  pending and open time shaded; then one linked row per path with its own small chart and its value now; the evidence
  as text folded away.
- **Problems**: history. **Config**: the 0.x NetBird map (peers, groups, policies, …) unchanged.

## Where routers are

For the Geo map. Per router address, the first that applies: the overlay's `hop_locations` (address, prefix or name
pattern → city), the sites themselves (public address or inside a LAN range → the site's `location`), a city code in
the reverse-DNS name (`internal/geo`: IATA codes and carriers' abbreviations per label, digits stripped, the
registrable domain never counts, Deutsche Telekom's letter scheme), or a language model's reading of the name.
Route targets are never placed (often anycast). Every place except the overlay's and the sites' is checked against
the fastest answer the router gave each site: light in fibre covers ~100 km per ms of round-trip time (+ 60 km
slack); a router named "ams" that answers a site in Munich in 2 ms is not in Amsterdam and stays unplaced, with the reason.

The language model (`internal/llm`) only sees names no rule reads, a few dozen per 10 minutes, each once (cached in
`geo.json`, "no hint" retried after 30 days). Backends in `NETMAP_LLM` order: `worker` = a `netmap worker` container
(image `netmap-worker`: netmap + the Claude Code CLI, headless, no tools; `CLAUDE_CODE_OAUTH_TOKEN` from
`claude setup-token` stays there) fetching questions from the core (`GET /api/worker/next`, `POST /api/worker/result`,
bearer `NETMAP_WORKER_TOKEN`); `api` = the Claude API with `NETMAP_ANTHROPIC_API_KEY` (plain HTTPS, model
`NETMAP_LLM_MODEL`, default `claude-haiku-5-5`). The model is told to read only location hints in the name, never
the operator's headquarters or the address's registration, and to answer "no city" otherwise.

## Settings

Per component or check (`monitor-rules.json`): mute until, notify (normal / never), open delay. Edited in the UI.

## Not in 1.0

The model-based incident analyst, learned daily patterns, the "many checks at once" grouping and per-peer mesh
pings of 0.x are gone – the diagnosis replaces them.

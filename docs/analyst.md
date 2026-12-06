# Incident analysis (optional)

netmap can ask a language model what most likely caused an incident and show the answer under the incident in the
monitoring view. netmap gathers the evidence itself, the model only writes text. It gets no tools and cannot act on
anything.

## What happens

1. **When**: the unit is a whole **event** (incidents at the same time and place, see README "Incidents") or an
   incident outside any event. It is analysed once it has been over for 5 minutes (incidents nearby can still join);
   one still going after `NETMAP_ANALYST_OPEN_AFTER` (default 15 min) gets an interim analysis of everything so far
   and a final one when it is over; an event that grew after its analysis is analysed again (at most 3 analyses per
   event). Each analysis reads the event's members as they are when it runs. Kinds: down, loss, latency, unusual
   latency/jitter, "many checks at once", certificates (route changes, peers going offline and patterns don't start an
   analysis, but route changes are part of the evidence). Incidents from before the analyst was switched on are left
   alone. "explain" in the incidents tab analyses the incident's whole event.
2. **Evidence**: the incidents, the measurements of their checks (all runners) from 30 min before to 15 min after,
   other checks that were unusual then, reference checks (the site's routing peers and public address, the proxy
   front doors), confirmed route changes (incl. the internet path under NetBird tunnels), other monitoring events,
   incidents of the same checks in the 7 days before, known patterns, the map context (sites, routing peers, public
   path), and from other systems:
   - **NetBird activity log** (configuration changes, peer logins), read with netmap's own token. Only the activity,
     the object's name/domain/mesh address and whether a user or the system did it are kept; e-mail addresses, user
     ids, serial numbers, locations and connection addresses are dropped while decoding.
   - **Proxmox tasks** (backups, migrations, start/stop, updates) of every configured cluster, read with netmap's
     PVEAuditor token. Only type, node, guest id, times, status and whether root/a user/a token started it.
3. **Secrets** are scrubbed from the text for every backend: bearer/basic credentials, `key=`/`token=`/`password=` values,
   credentials in URLs, PEM blocks, JWTs, long random strings.
4. **Pseudonymisation** (per backend): every name netmap knows (sites, boxes, peers and their DNS names and ids,
   networks, resources, service domains, zones, check targets, names of hand-written checks), every address, e-mail and
   NetBird id becomes a token like `⟦host:3⟧`, `⟦site:B⟧`, `⟦ip:12⟧`. A legend tells the model what each token is
   (a NetBird routing peer of `⟦net:2⟧` in `⟦site:A⟧`, a LAN address, a web service with SSO …) without the name.
   Short forms of own names (`home.direct` for `home.direct.example.com`), IPv4 addresses hidden in reverse-DNS names
   and third-party host names that contain a site's name are replaced too. Well-known public resolvers stay readable.
   The answer's tokens are put back (also slightly mangled ones like `[[host:3]]`; tokens the legend doesn't have stay
   visible and are reported), and names that are map boxes become links.
   The mapping stays on netmap's disk (`$NETMAP_DATA/analyses/<job>.map.json`).
   What can still identify the network: its structure (how many sites, gateways, which ISPs a traceroute passes),
   free text netmap doesn't know as a name (e.g. a message of a check that was renamed since).
5. **Backends**, tried in `NETMAP_ANALYST_ORDER`:
   - `local`: a self-hosted model, Ollama's native API (context size set with `num_ctx`) or any OpenAI-compatible
     endpoint. Pseudonymisation is off by default (the data stays in your network); scrubbing stays on.
   - `claude`: Claude Code in headless mode, run by a separate worker (`netmap analyst`, image
     `ghcr.io/yniverz/netmap-analyst`). The worker polls netmap for jobs with its own token, gets the prompt
     (pseudonymised unless switched off) and runs the official `claude` CLI with no tools, no MCP servers, no
     settings/skills/slash commands, no session kept, in an empty working directory, with only the variables it needs
     (none of the worker's own). Auth: a token from `claude setup-token` (`CLAUDE_CODE_OAUTH_TOKEN`) or an API key.
   A job waits up to `NETMAP_ANALYST_FALLBACK_AFTER` (default 30 min) for the first backend in the order before a later
   one may take it; when none is available it stays queued (expires after 24 h). At most `NETMAP_ANALYST_PER_HOUR`
   (default 6) automatic analyses start per hour.
6. **Context size**: the evidence is shortened step by step (reference checks first) until it fits the local model's
   `num_ctx`; Ollama's token count is checked afterwards and a full context is reported on the analysis.

Every analysis keeps what was sent (`what the model saw` link, `$NETMAP_DATA/analyses/<job>.prompt.txt`).

## Configuration

| Variable | |
|---|---|
| `NETMAP_ANALYST` | `on` (automatic), `manual` (only "explain"), `off` (default) |
| `NETMAP_ANALYST_ORDER` | backend order, default `local,claude` |
| `NETMAP_ANALYST_LOCAL` | `url=http://ollama:11434 model=<name> [api=ollama\|openai] [num_ctx=32768] [think=on] [pseudonymize=off] [timeout=20m]` |
| `NETMAP_ANALYST_LOCAL_KEY(_FILE)` | bearer key for an OpenAI-compatible endpoint, if it needs one |
| `NETMAP_ANALYST_WORKER_TOKEN(_FILE)` | enables the `claude` backend; the worker's token (≥ 24 characters) |
| `NETMAP_ANALYST_CLAUDE_PSEUDONYMIZE` | `on` (default) / `off` |
| `NETMAP_ANALYST_FALLBACK_AFTER` | default `30m`; `0s` = next backend right away |
| `NETMAP_ANALYST_OPEN_AFTER` | default `15m` |
| `NETMAP_ANALYST_PER_HOUR` | default `6` |
| `NETMAP_ANALYST_SOURCES` | default `netbird,proxmox` (drop one to leave it out) |

Worker (`netmap analyst`): `NETMAP_SERVER` (netmap's URL), `NETMAP_ANALYST_TOKEN(_FILE)` (the same token),
`CLAUDE_CODE_OAUTH_TOKEN(_FILE)` or `ANTHROPIC_API_KEY`, `NETMAP_CLAUDE_MODEL` (default `sonnet`),
`NETMAP_CLAUDE_EFFORT`, `NETMAP_CLAUDE_TIMEOUT` (default `10m`), `NETMAP_CLAUDE_BIN`.

```yaml
  netmap-analyst:
    image: ghcr.io/yniverz/netmap-analyst:<version>
    restart: unless-stopped
    environment:
      NETMAP_SERVER: http://netmap:8080
      NETMAP_ANALYST_TOKEN_FILE: /run/secrets/analyst_token
      CLAUDE_CODE_OAUTH_TOKEN_FILE: /run/secrets/claude_token
    volumes:
      - ./analyst_token:/run/secrets/analyst_token:ro
      - ./claude_token:/run/secrets/claude_token:ro
```

API: `GET /api/monitor/analyst` (backends, jobs), `POST /api/monitor/analyse` `{incident, backend?}` (needs
`X-Netmap: 1`), `GET /api/monitor/analyses/<job>/prompt`; incidents carry `analysis`. The worker uses
`GET /api/analyst/next` and `POST /api/analyst/result` with `Authorization: Bearer <token>` (exempt from
`X-Netmap-Key`, like the probes).

An analysis is a likely cause, not a proof: the model only sees what netmap measured and is told to answer "unclear"
when the evidence doesn't decide it.

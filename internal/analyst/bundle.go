package analyst

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/model"
	"github.com/yniverz/netmap/internal/monitor"
	"github.com/yniverz/netmap/internal/nbstatus"
	"github.com/yniverz/netmap/internal/netbird"
	"github.com/yniverz/netmap/internal/proxmox"
)

// Sources is what other systems add to netmap's own evidence (each part optional).
type Sources struct {
	EventTitle string // netmap's own grouping of the incidents (e.g. "Lake unreachable"), if they form one event
	Audit      []netbird.AuditEvent
	AuditErr   string
	Tasks      []proxmox.Task
	TasksErr   string
	TasksAsked bool
	AuditAsked bool
}

// Render writes the evidence as compact text for a model: incidents, map context, the checks with their
// measurements, route changes, other events, NetBird activity, Proxmox tasks, known patterns.
func Render(ev monitor.Evidence, src Sources, md *model.Model, loc *time.Location) string {
	if loc == nil {
		loc = time.UTC
	}
	ts := func(t time.Time) string { return t.In(loc).Format("15:04") }
	day := func(t time.Time) string { return t.In(loc).Format("2006-01-02 15:04") }
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	_, off := ev.From.In(loc).Zone()
	w("All times are local time (%s, UTC%+d). Analysis requested %s.\n", loc.String(), off/3600, day(ev.Now))
	w("Evidence window: %s – %s.\n", day(ev.From), day(ev.To))
	if ev.Onset {
		b.WriteString("The incidents lasted long: the window covers how they began; the incident checks themselves are shown over their whole duration.\n")
	}
	b.WriteString("\n")

	w("## Incidents to explain\n")
	if src.EventTitle != "" {
		w("netmap grouped them into one event (same time, same place): %q\n", src.EventTitle)
	}
	for i, in := range ev.Incidents {
		state := "ended"
		dur := in.End.Sub(in.Start)
		if in.Open {
			state, dur = "STILL OPEN", ev.Now.Sub(in.Start)
		} else if in.Cleared {
			state = "ended without a recovery (check removed or peer went offline)"
		}
		w("%d. [%s] %s – measured by %s – %s → %s (%s, %s)\n", i+1, in.Kind, in.Name, runnerName(in.By), day(in.Start),
			endText(in, ts), fmtDur(dur), state)
		w("   start: %s\n", in.StartMsg)
		if in.EndMsg != "" {
			w("   end: %s\n", in.EndMsg)
		}
		if in.Kind != monitor.EvGroup && !hasCheck(ev.Checks, in.Check) {
			b.WriteString("   (no stored measurements for this check any more – it was renamed or removed since)\n")
		}
		if len(in.Members) > 0 {
			var ms []string
			for _, m := range in.Members {
				ms = append(ms, fmt.Sprintf("%s (%s, %s)", m.Name, m.Kind, runnerName(m.By)))
			}
			w("   checks involved: %s\n", strings.Join(ms, "; "))
		}
	}
	b.WriteString("\n")

	if ctx := mapContext(md, ev); ctx != "" {
		w("## Map context\n%s\n", ctx)
	}

	w("## Measurements\n")
	b.WriteString("Format per check: what it is, normal = median of the 24 h before the window, then time-bucketed " +
		"median/max latency in ms and packet loss; \"–\" = no answer at all in that bucket.\n")
	var lastWhy string
	for _, c := range ev.Checks {
		if c.Why != lastWhy {
			w("\n### %s\n", whyTitle(c.Why))
			lastWhy = c.Why
		}
		what := string(c.Kind)
		target := c.Target
		if c.Port > 0 {
			target = fmt.Sprintf("%s:%d", c.Target, c.Port)
		}
		where := strings.Join(c.Group, " / ")
		w("- %s — %s %s, measured by %s", c.Name, what, target, runnerName(c.By))
		if where != "" {
			w(", on the map: %s", where)
		}
		if c.Layer != "" {
			w(", layer: %s", layerText(c.Layer))
		}
		b.WriteString("\n")
		if c.Baseline > 0 || c.BaseLoss > 0 {
			w("  normal: %s ms, loss %s", num(c.Baseline), pct(c.BaseLoss))
		} else {
			b.WriteString("  normal: unknown (no answers in the 24 h before)")
		}
		w("; in the window: peak median %s ms, peak loss %s", num(c.Peak), pct(c.PeakLoss))
		if c.DownMin > 0 {
			w(", %d min without any answer", c.DownMin)
		}
		b.WriteString("\n")
		if p := c.PeerNow; p != nil {
			st := "connected"
			if !p.Connected {
				st = "NOT connected"
			}
			if p.LoginExpired {
				st += ", login expired (needs the user to log in again)"
			}
			if !p.LastSeen.IsZero() {
				st += ", last seen " + day(p.LastSeen)
			}
			if p.OS != "" {
				st += ", " + p.OS
			}
			if p.Version != "" {
				st += ", NetBird " + p.Version
			}
			w("  NetBird management now (not at the time): %s\n", st)
		}
		if c.Link != nil {
			w("  NetBird connection from netmap's host (now, not at the time): %s\n", linkText(c.Link))
		}
		if len(c.Points) > 0 {
			w("  %s steps: ", fmtDur(c.Step))
			var parts []string
			for _, p := range c.Points {
				if !p.OK {
					parts = append(parts, ts(p.Time)+" –")
					continue
				}
				s := fmt.Sprintf("%s %s/%s", ts(p.Time), num(p.Med), num(p.Max))
				if p.Loss > 0 {
					s += " " + pct(p.Loss)
				}
				parts = append(parts, s)
			}
			b.WriteString(strings.Join(parts, " | "))
			b.WriteString("\n")
		}
	}
	if len(ev.Quiet) > 0 {
		var q []string
		for _, g := range ev.Quiet {
			q = append(q, fmt.Sprintf("%s: %d", g.Group, g.Normal))
		}
		w("\nOther checks that stayed normal in the window, by map group: %s\n", strings.Join(q, ", "))
	}
	b.WriteString("\n")

	w("## Route changes in the window (traceroutes, confirmed)\n")
	if len(ev.Routes) == 0 {
		b.WriteString("none\n")
	}
	for _, r := range ev.Routes {
		kind := "path"
		if r.Underlay {
			kind = "internet path under the NetBird tunnel"
		}
		w("- %s %s to %s (measured by %s):\n    before: %s\n    after:  %s\n", ts(r.At), kind, r.Name, runnerName(r.By),
			routeText(r.Before), routeText(r.After))
	}
	b.WriteString("\n")

	w("## Other monitoring events in the window\n")
	n := 0
	for _, e := range ev.Events {
		if isIncidentEvent(e, ev.Incidents) {
			continue
		}
		w("- %s %s [%s, %s]: %s\n", ts(e.Time), e.Name, e.Kind, runnerName(e.By), e.Message)
		n++
	}
	if n == 0 {
		b.WriteString("none\n")
	}
	b.WriteString("\n")

	if src.AuditAsked {
		w("## NetBird activity log (configuration changes, peer logins) in the window\n")
		switch {
		case src.AuditErr != "":
			w("not available: %s\n", src.AuditErr)
		case len(src.Audit) == 0:
			b.WriteString("none\n")
		}
		for _, a := range src.Audit {
			w("- %s %s (%s) by %s", ts(a.Time), a.Activity, a.Code, a.Initiator)
			if a.Name != "" {
				w(": %s", a.Name)
			}
			if a.Domain != "" {
				w(" (%s)", a.Domain)
			}
			if a.IP != "" {
				w(" [%s]", a.IP)
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	if src.TasksAsked {
		w("## Proxmox tasks in the window (all clusters)\n")
		if src.TasksErr != "" {
			w("partly not available: %s\n", src.TasksErr)
		}
		if len(src.Tasks) == 0 {
			b.WriteString("none\n")
		}
		for _, t := range src.Tasks {
			end := "running"
			if !t.End.IsZero() {
				end = ts(t.End)
			}
			w("- %s–%s %s on node %s (cluster %s)", ts(t.Start), end, taskText(t.Type), t.Node, t.Cluster)
			if t.ID != "" {
				w(", guest %s", t.ID)
			}
			if t.Status != "" && t.Status != "OK" {
				w(", status: %s", t.Status)
			}
			if t.User != "" {
				w(", started by %s", t.User)
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	if len(ev.Earlier) > 0 {
		w("## Earlier incidents of the same checks (7 days before, newest first)\n")
		for _, in := range ev.Earlier {
			end := "?"
			if !in.End.IsZero() {
				end = ts(in.End)
			}
			w("- %s %s–%s [%s, %s] %s\n", in.Start.In(loc).Format("Mon 01-02"), ts(in.Start), end, in.Kind, runnerName(in.By), in.StartMsg)
		}
		b.WriteString("\n")
	}
	var pats []string
	for _, p := range ev.Patterns {
		when := "daily"
		if p.Weekday >= 0 {
			when = "every " + time.Weekday(p.Weekday).String()
		}
		pats = append(pats, fmt.Sprintf("- %s: %s around %02d:%02d for ~%d min (%s, %s; %d checks)", p.Name, p.Signal, p.Start/60, p.Start%60,
			p.ExpectedMin, when, p.Source, len(p.Members)))
	}
	if len(pats) > 0 {
		w("## Known recurring patterns (expected deviations)\n%s\n\n", strings.Join(pats, "\n"))
	}
	if len(ev.Probes) > 0 {
		var ps []string
		for p, t := range ev.Probes {
			ps = append(ps, fmt.Sprintf("%s (last report %s)", p, day(t)))
		}
		sort.Strings(ps)
		w("## Probes\n%s\n", strings.Join(ps, ", "))
	}
	return b.String()
}

func runnerName(by string) string {
	switch by {
	case monitor.Server, "":
		return "netmap (server)"
	case "netbird":
		return "NetBird management (peer status)"
	}
	return "probe " + by
}

func endText(in monitor.Incident, ts func(time.Time) string) string {
	if in.Open || in.End.IsZero() {
		return "now"
	}
	return ts(in.End)
}

func whyTitle(w string) string {
	switch w {
	case "incident":
		return "Checks the incidents are about"
	case "also unusual":
		return "Other checks that were unusual in the window"
	case "site gateway":
		return "Reference: routing peers (gateways) of the sites involved"
	case "site public address":
		return "Reference: public addresses of the sites involved"
	case "front door":
		return "Reference: reverse-proxy front doors (public path)"
	case "same host":
		return "Reference: other checks on the same host"
	}
	return w
}

func layerText(l string) string {
	switch l {
	case monitor.LayerFront:
		return "front door (public path to the reverse proxy)"
	case monitor.LayerBackend:
		return "backend (target requested directly)"
	case monitor.LayerService:
		return "end to end (public URL)"
	case monitor.LayerPort:
		return "L4 port relayed by a reverse-proxy instance (connection held open = relayed to the backend)"
	}
	return l
}

func linkText(l *nbstatus.Link) string {
	s := l.Status
	if l.Type != "" {
		s += ", " + l.Type
	}
	if l.Type == "Relayed" && l.Relay != "" {
		s += " via relay " + l.Relay
	}
	if l.LocalType != "" || l.RemoteType != "" {
		s += fmt.Sprintf(" (ICE %s → %s)", l.LocalType, l.RemoteType)
	}
	if l.LatencyMS > 0 {
		s += fmt.Sprintf(", %s ms", num(l.LatencyMS))
	}
	if !l.Updated.IsZero() {
		s += ", last change " + l.Updated.UTC().Format("2006-01-02 15:04 UTC")
	}
	return s
}

func routeText(r checks.Route) string {
	var hops []string
	for _, h := range r.Hops {
		switch {
		case h.IP == "":
			hops = append(hops, "*")
		case h.Name != "":
			hops = append(hops, fmt.Sprintf("%s (%s) %sms", h.Name, h.IP, num(h.RTT)))
		default:
			hops = append(hops, fmt.Sprintf("%s %sms", h.IP, num(h.RTT)))
		}
	}
	s := strings.Join(hops, " → ")
	if !r.Reached {
		s += " (target not reached)"
	}
	return s
}

func taskText(t string) string {
	known := map[string]string{"vzdump": "backup (vzdump)", "qmigrate": "VM migration", "vzmigrate": "container migration",
		"qmstart": "VM start", "qmstop": "VM stop", "qmshutdown": "VM shutdown", "qmreboot": "VM reboot", "vzstart": "container start",
		"vzstop": "container stop", "vzshutdown": "container shutdown", "vzreboot": "container reboot", "aptupdate": "package list update",
		"hamigrate": "HA migration", "harelocate": "HA relocation", "srvrestart": "service restart", "srvreload": "service reload",
		"startall": "start all guests", "stopall": "stop all guests", "imgdel": "image delete", "zfspool": "ZFS pool task"}
	if k, ok := known[t]; ok {
		return k
	}
	return t
}

func isIncidentEvent(e monitor.Event, incs []monitor.Incident) bool {
	for _, in := range incs {
		if e.Check == in.Check && e.By == in.By && (e.Time.Equal(in.Start) || e.Time.Equal(in.End)) {
			return true
		}
	}
	return false
}

// mapContext: the sites and their gateways, where netmap and the probes sit, the public entry path.
func mapContext(md *model.Model, ev monitor.Evidence) string {
	if md == nil {
		return ""
	}
	var b strings.Builder
	sites := map[string]bool{}
	for _, c := range ev.Checks {
		if len(c.Group) > 0 {
			sites[c.Group[0]] = true
		}
	}
	nodes := map[string]*model.Node{}
	byPeer := map[string]*model.Node{}
	for _, n := range md.Nodes {
		nodes[n.ID] = n
		if n.PeerID != "" {
			byPeer[n.PeerID] = n
		}
	}
	for _, nw := range md.Networks {
		var gws []string
		for _, r := range nw.Routers {
			n := byPeer[r]
			if n == nil {
				n = nodes[r]
			}
			if n != nil {
				state := "connected"
				if !n.Connected {
					state = "NOT connected"
				}
				gws = append(gws, fmt.Sprintf("%s (%s)", n.Label, state))
			}
		}
		var res []string
		for _, r := range nw.Resources {
			if strings.Contains(r.Address, "/") && !strings.HasSuffix(r.Address, "/32") && !strings.HasSuffix(r.Address, "/128") {
				res = append(res, r.Address)
			}
		}
		fmt.Fprintf(&b, "- NetBird network %s: routing peers %s", nw.Name, orNone(strings.Join(gws, ", ")))
		if len(gws) > 1 {
			b.WriteString(" (HA: clients use the best connected one)")
		}
		if len(res) > 0 {
			fmt.Fprintf(&b, "; subnets %s", strings.Join(res, ", "))
		}
		b.WriteString("\n")
	}
	if len(md.Entry.Public) > 0 {
		label := func(id string) string {
			if n := nodes[id]; n != nil {
				return n.Label
			}
			for _, c := range md.Containers {
				if c.ID == id && c.Label != "" {
					return c.Label
				}
			}
			return id
		}
		var segs []string
		for _, s := range md.Entry.Public {
			segs = append(segs, strings.TrimSpace(label(s[0])+" → "+label(s[1])+" ("+s[2]+")"))
		}
		fmt.Fprintf(&b, "- public web path: %s\n", strings.Join(segs, "; "))
	}
	b.WriteString("- netmap (\"server\") measures from its own host; peers are pinged over the NetBird mesh, LAN hosts of other sites through those sites' routing peers, public names via public DNS.\n")
	return b.String()
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func num(v float64) string {
	switch {
	case v == 0:
		return "0"
	case v >= 100:
		return fmt.Sprintf("%.0f", v)
	case v >= 10:
		return fmt.Sprintf("%.1f", v)
	}
	return fmt.Sprintf("%.2f", math.Round(v*100)/100)
}

func pct(v float64) string {
	if v <= 0 {
		return "0%"
	}
	return fmt.Sprintf("%.0f%%", math.Max(1, v*100))
}

func fmtDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh %02dmin", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

// Trim shortens evidence step by step so it fits a small context window (levels 1–6).
func Trim(ev monitor.Evidence, level int) monitor.Evidence {
	var cs []monitor.CheckEvidence
	related := 0
	for _, c := range ev.Checks {
		c := c
		switch {
		case c.Why == "incident":
			switch {
			case level >= 6 && c.By != monitor.Server:
				c.Points = nil // a probe's copy: its numbers stay, the series goes
			case level >= 5:
				c.Points = thin(c.Points, 16)
			case level >= 4:
				c.Points = thin(c.Points, 30)
			}
		case c.Why == "also unusual":
			related++
			if level >= 6 && related > 8 {
				continue
			}
			if level >= 3 {
				c.Points = nil
			} else if level >= 2 {
				c.Points = thin(c.Points, 16)
			}
		default: // references
			if level >= 3 {
				continue
			}
			c.Points = nil
		}
		cs = append(cs, c)
	}
	ev.Checks = cs
	if level >= 2 && len(ev.Routes) > 12 {
		ev.Routes = ev.Routes[:12]
	}
	if level >= 5 && len(ev.Routes) > 6 {
		ev.Routes = ev.Routes[:6]
	}
	if level >= 3 && len(ev.Events) > 50 {
		ev.Events = ev.Events[len(ev.Events)-50:]
	}
	if level >= 5 && len(ev.Events) > 25 {
		ev.Events = ev.Events[len(ev.Events)-25:]
	}
	if level >= 5 && len(ev.Earlier) > 8 {
		ev.Earlier = ev.Earlier[:8]
	}
	return ev
}

func thin(pts []monitor.EvidencePoint, n int) []monitor.EvidencePoint {
	if len(pts) <= n {
		return pts
	}
	out := make([]monitor.EvidencePoint, 0, n)
	step := float64(len(pts)) / float64(n)
	for i := 0; i < n; i++ {
		out = append(out, pts[int(float64(i)*step)])
	}
	return out
}

func hasCheck(cs []monitor.CheckEvidence, id string) bool {
	id = strings.TrimPrefix(id, "trace:")
	for _, c := range cs {
		if c.ID == id {
			return true
		}
	}
	return false
}

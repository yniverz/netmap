package analyst

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yniverz/netmap/internal/model"
	"github.com/yniverz/netmap/internal/monitor"
	"github.com/yniverz/netmap/internal/netbird"
	"github.com/yniverz/netmap/internal/proxmox"
)

// Config for the analyst.
type Config struct {
	DataDir  string
	Backends []Backend // in order of preference
	// FallbackAfter: how long a job waits for an earlier backend in the order before a later one may take it
	// (0 = take the first available one right away).
	FallbackAfter time.Duration
	OpenAfter     time.Duration // analyse an incident that is still open after this long (default 15 min)
	SettleAfter   time.Duration // wait this long after an incident ended (incidents nearby may still join)
	MaxPerHour    int           // analyses started per hour, all backends (default 6)
	MaxAge        time.Duration // queued jobs older than this expire (default 24 h)
	Kinds         map[string]bool
	WorkerToken   string // for the remote backend's worker
	Location      *time.Location
	Monitor       *monitor.Monitor
	Model         func() *model.Model
	NetBird       *netbird.Client
	Proxmox       *proxmox.Client
	Log           *slog.Logger
	// Auto: analyse new incidents by itself (off = only on request)
	Auto bool
}

// DefaultKinds: what is worth an explanation (route changes, peers going offline and patterns are not).
var DefaultKinds = map[string]bool{monitor.EvDown: true, monitor.EvLoss: true, monitor.EvLatency: true, monitor.EvShift: true,
	monitor.EvJitter: true, monitor.EvGroup: true, monitor.EvCert: true}

// Job is one analysis of one or more incidents that happened together.
type Job struct {
	ID        string   `json:"id"`
	Incidents []string `json:"incidents"` // incident IDs (for an event: its analysable members when the job was made)
	// Unit: what is analysed – "ev:<event id>" (the whole event) or "in:<incident id>" (an incident outside any event)
	Unit     string    `json:"unit,omitempty"`
	Event    string    `json:"event,omitempty"`
	Names    []string  `json:"names"`
	Created  time.Time `json:"created"`
	Interim  bool      `json:"interim,omitempty"` // an incident was still open: a final analysis follows when all ended
	FinalOf  string    `json:"final_of,omitempty"`
	Status   string    `json:"status"`            // queued | running | done | failed | expired
	Waiting  string    `json:"waiting,omitempty"` // why it is still queued
	Force    string    `json:"force,omitempty"`   // only this backend (asked for by hand)
	Manual   bool      `json:"manual,omitempty"`
	Backend  string    `json:"backend,omitempty"`
	Pseudo   bool      `json:"pseudo,omitempty"`
	Started  time.Time `json:"started,omitzero"`
	Finished time.Time `json:"finished,omitzero"`
	Lease    time.Time `json:"lease,omitzero"` // a worker has it until then
	Attempts int       `json:"attempts,omitempty"`
	Runtime  float64   `json:"runtime_s,omitempty"`
	Model    string    `json:"model,omitempty"`
	Tokens   [2]int    `json:"tokens,omitempty"` // prompt, output
	Chars    int       `json:"prompt_chars,omitempty"`
	Raw      string    `json:"raw,omitempty"` // the model's answer as it came (pseudonymised)
	Result   *Result   `json:"result,omitempty"`
	Error    string    `json:"error,omitempty"`
	Warn     string    `json:"warn,omitempty"`
}

type state struct {
	Since time.Time `json:"since"` // incidents that started before the analyst was switched on are left alone
	Jobs  []*Job    `json:"jobs"`
}

// Analyst queues incidents, builds the evidence and runs the backends.
type Analyst struct {
	cfg Config

	mu         sync.Mutex
	st         state
	running    map[string]bool           // backend -> a job is running
	workerSeen atomic.Int64              // unix nanoseconds of the worker's last request (read without a.mu)
	pseudo     map[string]*Pseudonymizer // job id -> mapping (also on disk)
	kick       chan struct{}
}

const maxJobs = 2000

// New loads the state and prepares the backends.
func New(cfg Config) (*Analyst, error) {
	if cfg.Monitor == nil {
		return nil, errors.New("the analyst needs monitoring")
	}
	if len(cfg.Backends) == 0 {
		return nil, errors.New("no analysis backend configured")
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.OpenAfter <= 0 {
		cfg.OpenAfter = 15 * time.Minute
	}
	if cfg.SettleAfter <= 0 {
		cfg.SettleAfter = 5 * time.Minute
	}
	if cfg.MaxPerHour <= 0 {
		cfg.MaxPerHour = 6
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 24 * time.Hour
	}
	if cfg.Kinds == nil {
		cfg.Kinds = DefaultKinds
	}
	if cfg.Location == nil {
		cfg.Location = time.Local
	}
	a := &Analyst{cfg: cfg, running: map[string]bool{}, pseudo: map[string]*Pseudonymizer{}, kick: make(chan struct{}, 1)}
	for _, b := range cfg.Backends {
		if r, ok := b.(*Remote); ok {
			r.lastSeen = a.lastWorker
		}
	}
	a.load()
	if a.st.Since.IsZero() {
		a.st.Since = time.Now().UTC()
		a.save()
	}
	return a, nil
}

func (a *Analyst) dir() string       { return filepath.Join(a.cfg.DataDir, "analyses") }
func (a *Analyst) statePath() string { return filepath.Join(a.cfg.DataDir, "analyses.json") }
func (a *Analyst) lastWorker() time.Time {
	n := a.workerSeen.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

func (a *Analyst) load() {
	b, err := os.ReadFile(a.statePath())
	if err != nil {
		return
	}
	if err := json.Unmarshal(b, &a.st); err != nil {
		a.cfg.Log.Warn("analyses.json unreadable – starting empty", "err", err)
		a.st = state{}
	}
	for _, j := range a.st.Jobs { // a restart loses running work: queue it again
		if j.Status == "running" {
			j.Status, j.Lease = "queued", time.Time{}
		}
	}
}

// save writes the state (a.mu held or not yet shared).
func (a *Analyst) save() {
	if len(a.st.Jobs) > maxJobs {
		for _, j := range a.st.Jobs[:len(a.st.Jobs)-maxJobs] {
			os.Remove(filepath.Join(a.dir(), j.ID+".prompt.txt"))
			os.Remove(filepath.Join(a.dir(), j.ID+".map.json"))
		}
		a.st.Jobs = a.st.Jobs[len(a.st.Jobs)-maxJobs:]
	}
	b, _ := json.MarshalIndent(a.st, "", " ")
	tmp := a.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		os.Rename(tmp, a.statePath())
	}
}

func newID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return time.Now().UTC().Format("20060102-1504") + "-" + hex.EncodeToString(b)
}

// Run is the scheduler: every 30 s it queues new incidents and hands jobs to backends.
func (a *Analyst) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		if a.cfg.Auto {
			a.scan(time.Now())
		}
		a.dispatch(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.kick:
		}
	}
}

func (a *Analyst) poke() {
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

// scan queues analyses: the unit is a whole event (incidents at the same time and place) or an incident outside
// any event. A unit is analysed once it has been over for SettleAfter; one still going after OpenAfter gets an
// interim analysis and a final one when it is over; an event that grew after its analysis is analysed again.
func (a *Analyst) scan(now time.Time) {
	incs := a.cfg.Monitor.Incidents("", 1000, time.Time{})
	a.mu.Lock()
	defer a.mu.Unlock()
	add := planUnits(incs, a.st.Jobs, a.st.Since, now, a.cfg)
	for _, j := range add {
		j.ID = newID()
		a.st.Jobs = append(a.st.Jobs, j)
		a.cfg.Log.Info("analysis queued", "job", j.ID, "unit", j.Unit, "incidents", len(j.Incidents), "interim", j.Interim)
	}
	if len(add) > 0 {
		a.save()
	}
}

// unit is one thing to analyse.
type unit struct {
	key, event string
	incs       []monitor.Incident // analysable members
	start, end time.Time          // end = last activity (an event's end includes its route changes)
	open       bool
}

// analysable: kinds worth an explanation, not NetBird's own peer status, not from before the analyst existed.
func analysable(in monitor.Incident, cfg Config, since time.Time) bool {
	return cfg.Kinds[in.Kind] && in.By != "netbird" && !in.Start.Before(since)
}

// unitsOf groups the analysable incidents into units.
func unitsOf(incs monitor.Incidents, cfg Config, since, now time.Time) []*unit {
	byKey := map[string]*unit{}
	var order []*unit
	for _, in := range append(append([]monitor.Incident{}, incs.Current...), incs.Past...) {
		if !analysable(in, cfg, since) {
			continue
		}
		key := "in:" + in.ID()
		ev, isEv := incs.Events[in.Event]
		if in.Event != "" && isEv {
			key = "ev:" + in.Event
		}
		u := byKey[key]
		if u == nil {
			u = &unit{key: key}
			if isEv && in.Event != "" {
				u.event, u.start, u.end, u.open = in.Event, ev.Start, ev.End, ev.Open
			} else {
				u.start, u.end, u.open = in.Start, in.End, in.Open
			}
			if u.open || u.end.IsZero() {
				u.end = now
			}
			byKey[key] = u
			order = append(order, u)
		}
		u.incs = append(u.incs, in)
	}
	return order
}

const maxJobsPerUnit = 3

// planUnits decides which units get a new job now (pure: no state changes, no IDs).
func planUnits(incs monitor.Incidents, jobs []*Job, since, now time.Time, cfg Config) []*Job {
	byUnit := map[string][]*Job{}
	legacy := map[string]bool{} // incidents covered by jobs from before units existed
	for _, j := range jobs {
		if j.Unit != "" {
			byUnit[j.Unit] = append(byUnit[j.Unit], j)
			continue
		}
		for _, id := range j.Incidents {
			legacy[id] = true
		}
	}
	var out []*Job
	for _, u := range unitsOf(incs, cfg, since, now) {
		js := byUnit[u.key]
		if len(js) >= maxJobsPerUnit {
			continue
		}
		var last *Job
		known := map[string]bool{}
		for _, j := range js {
			if last == nil || j.Created.After(last.Created) {
				last = j
			}
			for _, id := range j.Incidents {
				known[id] = true
			}
		}
		var fresh []monitor.Incident // not covered by an analysis of this unit yet
		for _, in := range u.incs {
			if !known[in.ID()] && !legacy[in.ID()] {
				fresh = append(fresh, in)
			}
		}
		settled := !u.open && now.Sub(u.end) >= cfg.SettleAfter
		longOpen := u.open && now.Sub(u.start) >= cfg.OpenAfter
		var j *Job
		switch {
		case last != nil && (last.Status == "queued" || last.Status == "running"):
			// one at a time per unit; the job reads the event's current members when it runs
		case last != nil && last.Status != "done":
			// failed or expired: no automatic retry
		case last == nil && len(fresh) == 0:
			// everything already covered (legacy jobs)
		case last == nil && (settled || longOpen):
			j = &Job{Interim: u.open}
		case last != nil && last.Interim && settled:
			j = &Job{FinalOf: last.ID}
		case last != nil && !last.Interim && len(fresh) > 0 && (settled || u.open && now.Sub(fresh[0].Start) >= cfg.OpenAfter):
			j = &Job{Interim: u.open} // the event grew after its analysis
		}
		if j == nil {
			continue
		}
		j.Unit, j.Event, j.Created, j.Status = u.key, u.event, now.UTC(), "queued"
		for _, in := range u.incs {
			j.Incidents = append(j.Incidents, in.ID())
			j.Names = append(j.Names, in.Name)
		}
		out = append(out, j)
	}
	return out
}

func (a *Analyst) startedLastHour(now time.Time) int {
	n := 0
	for _, j := range a.st.Jobs {
		if !j.Started.IsZero() && now.Sub(j.Started) < time.Hour && !j.Manual {
			n++
		}
	}
	return n
}

// pick chooses the backend for a job: the first in order that is available, a later one only after
// FallbackAfter; a forced job only its backend.
func (a *Analyst) pick(ctx context.Context, j *Job, avail map[string]string, now time.Time) (Backend, string) {
	var why []string
	for i, b := range a.cfg.Backends {
		if j.Force != "" && b.Name() != j.Force {
			continue
		}
		reason, ok := avail[b.Name()]
		if !ok {
			okb, r := b.Available(ctx)
			if okb {
				r = ""
			}
			avail[b.Name()], reason = r, r
		}
		if reason != "" {
			why = append(why, b.Name()+": "+reason)
			continue
		}
		if i > 0 && j.Force == "" && a.cfg.FallbackAfter > 0 && now.Sub(j.Created) < a.cfg.FallbackAfter {
			why = append(why, fmt.Sprintf("waiting up to %s for %s before using %s", fmtDur(a.cfg.FallbackAfter), a.cfg.Backends[0].Name(), b.Name()))
			return nil, strings.Join(why, "; ")
		}
		if a.running[b.Name()] {
			why = append(why, b.Name()+": busy with another analysis")
			continue
		}
		return b, ""
	}
	if len(why) == 0 {
		why = append(why, "no backend named "+j.Force)
	}
	return nil, strings.Join(why, "; ")
}

func (a *Analyst) dispatch(ctx context.Context) {
	now := time.Now().UTC()
	a.mu.Lock()
	var queue []*Job
	changed := false
	for _, j := range a.st.Jobs {
		if j.Status == "running" && !j.Lease.IsZero() && now.After(j.Lease) { // the worker went away
			a.running[j.Backend] = false
			j.Status, j.Lease, j.Backend = "queued", time.Time{}, ""
			j.Waiting = "the worker did not answer in time"
			changed = true
		}
		if j.Status != "queued" {
			continue
		}
		if j.Backend != "" { // handed to a remote worker that hasn't fetched it yet
			if b := a.backend(j.Backend); b != nil && b.Remote() {
				if ok, _ := b.Available(ctx); ok {
					continue
				}
			}
			a.running[j.Backend] = false
			j.Backend = ""
			changed = true
		}
		if !j.Manual && now.Sub(j.Created) > a.cfg.MaxAge {
			j.Status, j.Waiting = "expired", "no backend took it within "+fmtDur(a.cfg.MaxAge)
			changed = true
			continue
		}
		if j.Attempts >= 3 {
			j.Status = "failed"
			changed = true
			continue
		}
		queue = append(queue, j)
	}
	// manual jobs first, then the oldest
	sort.SliceStable(queue, func(i, k int) bool {
		if queue[i].Manual != queue[k].Manual {
			return queue[i].Manual
		}
		return queue[i].Created.Before(queue[k].Created)
	})
	a.mu.Unlock()
	avail := map[string]string{}
	for _, j := range queue {
		a.mu.Lock()
		if !j.Manual && a.startedLastHour(now) >= a.cfg.MaxPerHour {
			j.Waiting = fmt.Sprintf("rate limit: %d analyses per hour", a.cfg.MaxPerHour)
			a.mu.Unlock()
			continue
		}
		a.mu.Unlock()
		b, why := a.pick(ctx, j, avail, now)
		a.mu.Lock()
		if b == nil {
			if j.Waiting != why {
				j.Waiting, changed = why, true
			}
			a.mu.Unlock()
			continue
		}
		j.Backend, j.Waiting = b.Name(), ""
		a.running[b.Name()] = true
		changed = true
		if b.Remote() {
			j.Waiting = "handed to the worker"
			a.mu.Unlock()
			continue // the worker fetches it (NextRemote)
		}
		j.Status, j.Started, j.Attempts = "running", now, j.Attempts+1
		a.save()
		a.mu.Unlock()
		go a.runLocal(ctx, j, b)
	}
	if changed {
		a.mu.Lock()
		a.save()
		a.mu.Unlock()
	}
}

func (a *Analyst) backend(name string) Backend {
	for _, b := range a.cfg.Backends {
		if b.Name() == name {
			return b
		}
	}
	return nil
}

// prepare builds the prompt for a job and a backend (a.mu not held).
func (a *Analyst) prepare(ctx context.Context, j *Job, b Backend) (Request, *Pseudonymizer, error) {
	var incs []monitor.Incident
	if j.Event != "" { // the whole event as it is now (it may have grown since the job was queued)
		all := a.cfg.Monitor.Incidents("", 1000, time.Time{})
		for _, in := range append(all.Current, all.Past...) {
			if in.Event == j.Event && in.Kind != monitor.EvRoute && in.Kind != monitor.EvPattern && in.Kind != monitor.EvLearned {
				incs = append(incs, in)
			}
		}
	}
	if len(incs) == 0 {
		for _, id := range j.Incidents {
			if in, ok := a.cfg.Monitor.FindIncident(id); ok {
				incs = append(incs, in)
			}
		}
	}
	if len(incs) == 0 {
		return Request{}, nil, errors.New("the incidents are no longer in the event log")
	}
	var md *model.Model
	if a.cfg.Model != nil {
		md = a.cfg.Model()
	}
	ev := a.cfg.Monitor.Evidence(incs, md)
	src := a.sources(ctx, ev.From, ev.To)
	if id := incs[0].Event; id != "" {
		if e, ok := a.cfg.Monitor.Incidents("", 1000, time.Time{}).Events[id]; ok {
			src.EventTitle = e.Title
		}
	}
	bundle := Render(ev, src, md, a.cfg.Location)
	for level := 1; b.MaxPromptChars() > 0 && len(bundle) > b.MaxPromptChars() && level <= 6; level++ {
		ev = Trim(ev, level)
		bundle = Render(ev, src, md, a.cfg.Location)
		j.Warn = fmt.Sprintf("evidence shortened (level %d) to fit the model's context", level)
	}
	bundle = ScrubSecrets(bundle)
	var p *Pseudonymizer
	legend := ""
	if b.Pseudonymize() {
		extra := a.cfg.Monitor.CheckTargets()
		p = NewPseudonymizer(md, extra, a.cfg.Monitor.ExtraCheckNames()...)
		for _, t := range src.Tasks {
			p.AddName("host", t.Cluster, "a Proxmox cluster")
			p.AddName("host", t.Node, "a Proxmox node")
		}
		bundle = p.Apply(bundle)
		legend = p.Legend()
	}
	req := Request{System: SystemPrompt, Prompt: UserPrompt(legend, bundle), Schema: Schema}
	if max := b.MaxPromptChars(); max > 0 && len(req.Prompt) > max {
		return req, p, fmt.Errorf("evidence too long for %s even when shortened (%d characters)", b.Name(), len(req.Prompt))
	}
	os.MkdirAll(a.dir(), 0o700)
	os.WriteFile(filepath.Join(a.dir(), j.ID+".prompt.txt"), []byte(req.Prompt), 0o600)
	if p != nil {
		mb, _ := json.Marshal(p.Entities())
		os.WriteFile(filepath.Join(a.dir(), j.ID+".map.json"), mb, 0o600)
	}
	j.Chars, j.Pseudo = len(req.Prompt), p != nil
	return req, p, nil
}

func (a *Analyst) sources(ctx context.Context, from, to time.Time) Sources {
	var s Sources
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	if a.cfg.NetBird != nil {
		s.AuditAsked = true
		ev, err := a.cfg.NetBird.AuditEvents(ctx, from, to)
		if err != nil {
			s.AuditErr = shortErr(err)
		}
		s.Audit = ev
	}
	if a.cfg.Proxmox != nil {
		s.TasksAsked = true
		ts, err := a.cfg.Proxmox.Tasks(ctx, from, to)
		if err != nil {
			s.TasksErr = shortErr(err)
		}
		s.Tasks = ts
	}
	return s
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

func (a *Analyst) runLocal(ctx context.Context, j *Job, b Backend) {
	req, p, err := a.prepare(ctx, j, b)
	var out Output
	if err == nil {
		out, err = b.Run(ctx, req)
	}
	a.finish(j, b.Name(), p, out, err)
}

// finish stores a backend's answer (a.mu not held).
func (a *Analyst) finish(j *Job, backend string, p *Pseudonymizer, out Output, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.running[backend] = false
	j.Finished, j.Lease = time.Now().UTC(), time.Time{}
	j.Runtime = out.Runtime.Seconds()
	if j.Runtime == 0 && !j.Started.IsZero() {
		j.Runtime = j.Finished.Sub(j.Started).Seconds()
	}
	j.Model, j.Tokens = out.Model, [2]int{out.PromptTokens, out.OutputTokens}
	if out.Warn != "" {
		j.Warn = strings.TrimPrefix(j.Warn+"; "+out.Warn, "; ")
	}
	if err != nil {
		j.Error = shortErr(err)
		j.Status = "queued" // try again (another backend may take it); dispatch fails it after 3 attempts
		j.Waiting = "last attempt failed: " + j.Error
		if j.Attempts >= 3 {
			j.Status = "failed"
		}
		a.cfg.Log.Warn("analysis failed", "job", j.ID, "backend", backend, "err", err)
		a.save()
		a.poke()
		return
	}
	r := ParseResult(out.Text)
	r.restore(p)
	j.Raw, j.Result, j.Status, j.Error, j.Waiting = out.Text, &r, "done", "", ""
	a.cfg.Log.Info("analysis done", "job", j.ID, "backend", backend, "confidence", r.Confidence, "seconds", int(j.Runtime))
	a.save()
	a.poke()
}

// ---------------------------------------------------------------- API helpers

// Annotate adds the newest analysis to each incident.
func (a *Analyst) Annotate(incs *monitor.Incidents) {
	a.mu.Lock()
	defer a.mu.Unlock()
	latest := map[string]*Job{}
	for _, j := range a.st.Jobs {
		for _, id := range j.Incidents {
			cur := latest[id]
			// a finished analysis beats a newer queued one; among equals the newest wins
			if cur == nil || (j.Status == "done") == (cur.Status == "done") && j.Created.After(cur.Created) || j.Status == "done" && cur.Status != "done" {
				latest[id] = j
			}
		}
	}
	better := func(j, cur *Job) bool {
		return cur == nil || (j.Status == "done") == (cur.Status == "done") && j.Created.After(cur.Created) || j.Status == "done" && cur.Status != "done"
	}
	byEvent := map[string]*Job{}
	for _, j := range a.st.Jobs {
		if j.Event != "" && better(j, byEvent[j.Event]) {
			byEvent[j.Event] = j
		}
	}
	set := func(list []monitor.Incident) {
		for i := range list {
			j := latest[list[i].ID()]
			if e := byEvent[list[i].Event]; list[i].Event != "" && e != nil {
				j = e // the event's analysis covers all of it
			}
			if j != nil {
				list[i].Analysis = a.note(j)
			}
		}
	}
	set(incs.Current)
	set(incs.Past)
}

func (a *Analyst) note(j *Job) *monitor.AnalysisNote {
	n := &monitor.AnalysisNote{Job: j.ID, Status: j.Status, Backend: j.Backend, Model: j.Model, Interim: j.Interim,
		Incidents: len(j.Incidents), Waiting: j.Waiting, Error: j.Error, Warn: j.Warn, Finished: j.Finished, Runtime: j.Runtime,
		Pseudo: j.Pseudo}
	if r := j.Result; r != nil {
		n.Summary, n.Cause, n.Confidence, n.Evidence, n.NextSteps = r.Summary, r.Cause, r.Confidence, r.Evidence, r.NextSteps
		for _, m := range r.Mentions {
			if m.Node != "" {
				if n.Links == nil {
					n.Links = map[string]string{}
				}
				n.Links[m.Real] = m.Node
			}
		}
	}
	return n
}

// Jobs lists the jobs, newest first.
func (a *Analyst) Jobs(limit int) []Job {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []Job
	for i := len(a.st.Jobs) - 1; i >= 0 && (limit <= 0 || len(out) < limit); i-- {
		out = append(out, *a.st.Jobs[i])
	}
	return out
}

// Backends lists the backends with their state now.
func (a *Analyst) Backends(ctx context.Context) []map[string]any {
	var out []map[string]any
	for _, b := range a.cfg.Backends {
		ok, why := b.Available(ctx)
		out = append(out, map[string]any{"name": b.Name(), "available": ok, "why": why, "pseudonymize": b.Pseudonymize(), "remote": b.Remote()})
	}
	return out
}

// Prompt returns the text a job sent (for "what did the model see").
func (a *Analyst) Prompt(id string) (string, error) {
	if strings.ContainsAny(id, "/\\.") {
		return "", errors.New("bad id")
	}
	b, err := os.ReadFile(filepath.Join(a.dir(), id+".prompt.txt"))
	return string(b), err
}

// Request queues an analysis of one incident (and those that happened together with it) by hand;
// backend "" = the normal order.
func (a *Analyst) Request(incidentID, backend string) (string, error) {
	in, ok := a.cfg.Monitor.FindIncident(incidentID)
	if !ok {
		return "", errors.New("no such incident")
	}
	if backend != "" {
		found := false
		for _, b := range a.cfg.Backends {
			found = found || b.Name() == backend
		}
		if !found {
			return "", fmt.Errorf("no backend %q", backend)
		}
	}
	j := &Job{ID: newID(), Incidents: []string{in.ID()}, Names: []string{in.Name}, Created: time.Now().UTC(), Status: "queued",
		Interim: in.Open, Force: backend, Manual: true, Unit: "in:" + in.ID()}
	if in.Event != "" { // an incident of an event: analyse the whole event
		all := a.cfg.Monitor.Incidents("", 1000, time.Time{})
		if ev, ok := all.Events[in.Event]; ok {
			j.Unit, j.Event, j.Interim, j.Incidents, j.Names = "ev:"+in.Event, in.Event, ev.Open, nil, nil
			for _, x := range append(all.Current, all.Past...) {
				if x.Event == in.Event && x.Kind != monitor.EvRoute {
					j.Incidents = append(j.Incidents, x.ID())
					j.Names = append(j.Names, x.Name)
				}
			}
		}
	}
	a.mu.Lock()
	a.st.Jobs = append(a.st.Jobs, j)
	a.save()
	a.mu.Unlock()
	a.poke()
	return j.ID, nil
}

// ---------------------------------------------------------------- worker API

// WorkerAuth checks the worker's bearer token.
func (a *Analyst) WorkerAuth(token string) bool {
	return a.cfg.WorkerToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(a.cfg.WorkerToken)) == 1
}

// WorkerJob is what the worker gets.
type WorkerJob struct {
	ID      string  `json:"id"`
	Backend string  `json:"backend"`
	Request Request `json:"request"`
}

// NextRemote hands the oldest job meant for a remote backend to the worker (nil = nothing to do).
func (a *Analyst) NextRemote(ctx context.Context) (*WorkerJob, error) {
	a.mu.Lock()
	a.workerSeen.Store(time.Now().UnixNano())
	var j *Job
	var b Backend
	for _, x := range a.st.Jobs {
		if x.Status != "queued" || x.Backend == "" {
			continue
		}
		for _, cand := range a.cfg.Backends {
			if cand.Name() == x.Backend && cand.Remote() {
				j, b = x, cand
			}
		}
		if j != nil {
			break
		}
	}
	if j == nil {
		a.mu.Unlock()
		return nil, nil
	}
	j.Status, j.Started, j.Attempts, j.Lease, j.Waiting = "running", time.Now().UTC(), j.Attempts+1, time.Now().Add(15*time.Minute), ""
	a.save()
	a.mu.Unlock()
	req, p, err := a.prepare(ctx, j, b)
	if err != nil {
		a.finish(j, b.Name(), nil, Output{}, err)
		return nil, nil
	}
	a.mu.Lock()
	a.pseudo[j.ID] = p
	a.save()
	a.mu.Unlock()
	return &WorkerJob{ID: j.ID, Backend: b.Name(), Request: req}, nil
}

// WorkerResult is what the worker sends back.
type WorkerResult struct {
	ID           string  `json:"id"`
	Text         string  `json:"text"`
	Model        string  `json:"model,omitempty"`
	RuntimeS     float64 `json:"runtime_s"`
	PromptTokens int     `json:"prompt_tokens,omitempty"`
	OutputTokens int     `json:"output_tokens,omitempty"`
	Error        string  `json:"error,omitempty"`
}

// RemoteResult stores the worker's answer.
func (a *Analyst) RemoteResult(r WorkerResult) error {
	a.mu.Lock()
	a.workerSeen.Store(time.Now().UnixNano())
	var j *Job
	for _, x := range a.st.Jobs {
		if x.ID == r.ID {
			j = x
		}
	}
	if j == nil || j.Status != "running" {
		a.mu.Unlock()
		return errors.New("no such running job")
	}
	p := a.pseudo[j.ID]
	delete(a.pseudo, j.ID)
	backend := j.Backend
	a.mu.Unlock()
	if p == nil && j.Pseudo { // netmap restarted while the worker had the job: reload the mapping
		p = a.loadMapping(j.ID)
	}
	var err error
	if r.Error != "" {
		err = errors.New(r.Error)
	}
	a.finish(j, backend, p, Output{Text: r.Text, Model: r.Model, Runtime: time.Duration(r.RuntimeS * float64(time.Second)),
		PromptTokens: r.PromptTokens, OutputTokens: r.OutputTokens}, err)
	return nil
}

func (a *Analyst) loadMapping(id string) *Pseudonymizer {
	b, err := os.ReadFile(filepath.Join(a.dir(), id+".map.json"))
	if err != nil {
		return nil
	}
	var ents []Entity
	if json.Unmarshal(b, &ents) != nil {
		return nil
	}
	p := &Pseudonymizer{ents: map[string]*Entity{}, byToken: map[string]*Entity{}, alias: map[string]string{}, count: map[string]int{},
		used: map[string]bool{}, keep: map[string]bool{}}
	for i := range ents {
		e := ents[i]
		p.ents[strings.ToLower(e.Real)] = &e
		p.byToken[e.Token] = &e
	}
	return p
}

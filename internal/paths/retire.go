package paths

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// Retiring: the owner took a machine or service out of service for a while. Its outage problem closes as
// "retired", its paths count as off (no problem, nothing else blamed for it), and as soon as any of them answers
// again the retirement ends by itself. Only for an outage with one clear cause that every probe checking it agrees
// on – otherwise a network outage could be hidden by "retiring" the machine behind it.

// retirable: components that are one machine or one service.
func retirable(c string) bool {
	for _, p := range []string{"box:", "backend:", "svc:"} {
		if strings.HasPrefix(c, p) {
			return true
		}
	}
	return false
}

// retireCheck: "" when the problem may be retired, else why not (lock held).
func (b *Core) retireCheck(p *Problem) string {
	switch {
	case p.State == Closed:
		return "it is closed already"
	case p.Kind != PDown:
		return "only an outage can be retired"
	case len(p.Components) != 1:
		return fmt.Sprintf("the cause isn't clear – it could be any of %d things", len(p.Components))
	case !retirable(p.Components[0]):
		return "only a machine or a service can be retired"
	}
	c, down, probes := p.Components[0], 0, map[string]bool{}
	for key, tk := range b.tasks {
		if tk.Trace || !slices.Contains(tk.Path, c) {
			continue
		}
		switch b.verdicts[key].State {
		case OK, Degraded:
			return fmt.Sprintf("%s still reaches it (%s)", tk.Probe, tk.Name)
		case Down:
			down++
			probes[tk.Probe] = true
		}
	}
	if down == 0 {
		return "no check sees it down right now"
	}
	return ""
}

var errRetire = errors.New("no such open problem")

// Retire closes the problem as retired and keeps its cause off until it answers again.
func (b *Core) Retire(ctx context.Context, id int64, now time.Time) error {
	b.mu.Lock()
	var p *Problem
	for _, q := range b.problems {
		if q.ID == id {
			p = q
		}
	}
	if p == nil {
		b.mu.Unlock()
		return errRetire
	}
	if why := b.retireCheck(p); why != "" {
		b.mu.Unlock()
		return errors.New(why)
	}
	c := p.Components[0]
	r := b.rules[c]
	r.RetiredAt = now
	b.rules[c] = r
	p.State, p.Closed, p.Outcome = Closed, now, "retired"
	b.problems = slices.DeleteFunc(b.problems, func(q *Problem) bool { return q == p })
	b.recent = append(b.recent, p)
	b.logProblem(p)
	b.dirty = true
	var msg string
	if p.Notified {
		msg = fmt.Sprintf("⚪ Retired: %s\nnot checked until it answers again", Labeler{T: b.topo}.Label(c))
		if b.cfg.PublicURL != "" {
			msg += fmt.Sprintf("\n%s/#problem=%d", strings.TrimRight(b.cfg.PublicURL, "/"), p.ID)
		}
	}
	b.mu.Unlock()
	if msg != "" {
		b.send(ctx, msg)
	}
	return nil
}

// retiredOff turns the verdict of a path through a retired component off while it doesn't answer, and notes the
// components that answer again (lock held).
func (b *Core) retiredOff(tk *Task, v Verdict, back map[string]bool) Verdict {
	for _, c := range tk.Path {
		if r, ok := b.rules[c]; !ok || r.RetiredAt.IsZero() {
			continue
		} else if v.State == OK || v.State == Degraded {
			back[c] = true
		} else if v.State == Down {
			v.State, v.Err = Off, "retired since "+r.RetiredAt.Local().Format("02 Jan 15:04")
		}
	}
	return v
}

// unretire ends the retirement of components that answer again and says so (lock held).
func (b *Core) unretire(back map[string]bool, now time.Time) []string {
	var msgs []string
	keys := make([]string, 0, len(back))
	for c := range back {
		keys = append(keys, c)
	}
	sort.Strings(keys)
	for _, c := range keys {
		r := b.rules[c]
		since := r.RetiredAt
		r.RetiredAt = time.Time{}
		if r == (Rule{}) {
			delete(b.rules, c)
		} else {
			b.rules[c] = r
		}
		b.dirty = true
		msgs = append(msgs, fmt.Sprintf("🟢 Back: %s answers again\nretired %s ago, checked as usual again", Labeler{T: b.topo}.Label(c), dur(now.Sub(since))))
	}
	return msgs
}

// RetiredView is one retired machine or service (start page).
type RetiredView struct {
	Component string    `json:"component"`
	Label     string    `json:"label"`
	Since     time.Time `json:"since"`
}

// retiredList (lock held).
func (b *Core) retiredList() []RetiredView {
	var out []RetiredView
	for c, r := range b.rules {
		if !r.RetiredAt.IsZero() {
			out = append(out, RetiredView{Component: c, Label: Labeler{T: b.topo}.Label(c), Since: r.RetiredAt})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Since.After(out[j].Since) })
	return out
}

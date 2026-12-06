package proxmox

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Task is one Proxmox task (migration, backup, start/stop, update …) on a node.
type Task struct {
	Cluster string    `json:"cluster"`
	Node    string    `json:"node"`
	Type    string    `json:"type"`           // vzdump, qmigrate, vzstart, qmshutdown, aptupdate, …
	ID      string    `json:"id,omitempty"`   // the guest id it acted on, if any
	User    string    `json:"user,omitempty"` // only the realm-less kind: "root", "token" or "user"
	Start   time.Time `json:"start"`
	End     time.Time `json:"end,omitzero"`
	Status  string    `json:"status,omitempty"` // OK, an error text, or empty while running
}

// Tasks lists the tasks of every node of every cluster that ran between from and to (also those that started
// up to 6 h earlier and were still running). A PVEAuditor token
// sees all of them (Sys.Audit on /nodes). Errors are returned per cluster, joined.
func (c *Client) Tasks(ctx context.Context, from, to time.Time) ([]Task, error) {
	var out []Task
	var errs []string
	for _, s := range c.sources {
		ts, err := c.clusterTasks(ctx, s, from, to)
		if err != nil {
			errs = append(errs, s.Name+": "+err.Error())
		}
		out = append(out, ts...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start.Before(out[j].Start) })
	if len(errs) > 0 {
		return out, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return out, nil
}

func (c *Client) clusterTasks(ctx context.Context, s Source, from, to time.Time) ([]Task, error) {
	var lastErr error
	for _, ep := range s.Endpoints {
		a := &api{hc: c.httpClient(ep), base: ep.URL, auth: "PVEAPIToken=" + s.TokenID + "=" + s.Secret}
		var status []struct {
			Type   string `json:"type"`
			Name   string `json:"name"`
			Online int    `json:"online"`
		}
		if err := a.get(ctx, "/cluster/status", &status); err != nil {
			lastErr = err
			continue
		}
		var out []Task
		for _, n := range status {
			if n.Type != "node" || n.Online != 1 {
				continue
			}
			var raw []struct {
				Type   string `json:"type"`
				ID     string `json:"id"`
				User   string `json:"user"`
				Start  int64  `json:"starttime"`
				End    int64  `json:"endtime"`
				Status string `json:"status"`
			}
			path := fmt.Sprintf("/nodes/%s/tasks?source=all&limit=500&since=%d&until=%d", n.Name, from.Add(-6*time.Hour).Unix(), to.Unix())
			if err := a.get(ctx, path, &raw); err != nil {
				lastErr = err
				continue
			}
			for _, r := range raw {
				t := Task{Cluster: s.Name, Node: n.Name, Type: r.Type, ID: r.ID, User: userKind(r.User), Start: time.Unix(r.Start, 0).UTC(),
					Status: r.Status}
				if r.End > 0 {
					t.End = time.Unix(r.End, 0).UTC()
					if t.End.Before(from) {
						continue // over before the window
					}
				}
				if t.Start.After(to) {
					continue
				}
				out = append(out, t)
			}
		}
		return out, nil
	}
	return nil, lastErr
}

// userKind keeps whether a person, root or an API token started a task, not who.
func userKind(u string) string {
	switch {
	case u == "":
		return ""
	case strings.Contains(u, "!"):
		return "token"
	case strings.HasPrefix(u, "root@"):
		return "root"
	}
	return "user"
}

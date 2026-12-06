package netbird

import (
	"context"
	"sort"
	"time"
)

// AuditEvent is one entry of NetBird's activity log, reduced to what explains a network change. The
// initiator's email and id, the peer's serial number, its location and connection address and every other
// meta field are dropped while decoding: only the names below get through.
type AuditEvent struct {
	Time     time.Time `json:"timestamp"`
	Code     string    `json:"activity_code"` // e.g. policy.update, peer.login.expire
	Activity string    `json:"activity"`      // in words
	Target   string    `json:"target_id"`
	// Initiator: "user" or "system" only (whoever did it; the account's users are not named)
	Initiator string `json:"-"`
	// Name of the object (peer, policy, group, service …) and, where the event has them, its domain / DNS name
	Name   string `json:"name,omitempty"`
	Domain string `json:"domain,omitempty"`
	IP     string `json:"ip,omitempty"` // mesh address of a peer event
	OS     string `json:"os,omitempty"`
}

type auditRaw struct {
	Time          time.Time `json:"timestamp"`
	Code          string    `json:"activity_code"`
	Activity      string    `json:"activity"`
	Target        string    `json:"target_id"`
	InitiatorName string    `json:"initiator_name"`
	Meta          struct {
		Name     string `json:"name"`
		Domain   string `json:"domain"`
		FQDN     string `json:"fqdn"`
		Hostname string `json:"hostname"`
		IP       string `json:"ip"`
		OS       string `json:"os"`
	} `json:"meta"`
}

// AuditEvents returns the activity log entries between from and to (oldest first). Needs a token that may
// read the activity log (an auditor service user can).
func (c *Client) AuditEvents(ctx context.Context, from, to time.Time) ([]AuditEvent, error) {
	var raw []auditRaw
	if err := c.get(ctx, "/events/audit", &raw); err != nil {
		return nil, err
	}
	var out []AuditEvent
	for _, r := range raw {
		if r.Time.Before(from) || r.Time.After(to) {
			continue
		}
		e := AuditEvent{Time: r.Time.UTC(), Code: r.Code, Activity: r.Activity, Target: r.Target, Name: r.Meta.Name,
			Domain: r.Meta.Domain, IP: r.Meta.IP, OS: r.Meta.OS, Initiator: "user"}
		if e.Name == "" {
			e.Name = r.Meta.Hostname
		}
		if e.Domain == "" {
			e.Domain = r.Meta.FQDN
		}
		if r.InitiatorName == "" || r.InitiatorName == "System" || r.InitiatorName == "system" {
			e.Initiator = "system"
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, nil
}

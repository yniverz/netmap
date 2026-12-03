// Package nbstatus reads the connection details of netmap's own NetBird client: the JSON that
// `netbird status --json` prints, written to a file by the host (the container can't talk to the daemon).
// The management API doesn't have these – how each peer is reached (P2P or relayed) and over which
// public endpoints is only known to the client.
package nbstatus

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// Link is how netmap's NetBird client currently reaches one peer.
type Link struct {
	MeshIP     string    `json:"mesh_ip"`
	FQDN       string    `json:"fqdn,omitempty"`
	Status     string    `json:"status"`               // Connected, Idle (lazy, no tunnel), Connecting …
	Type       string    `json:"type,omitempty"`       // P2P or Relayed
	LocalType  string    `json:"local_type,omitempty"` // ICE candidate types: host, srflx, prflx, relay
	RemoteType string    `json:"remote_type,omitempty"`
	Local      string    `json:"local,omitempty"`  // ip:port this side uses
	Remote     string    `json:"remote,omitempty"` // ip:port of the peer (its public address for srflx)
	Relay      string    `json:"relay,omitempty"`  // relay host the peer is reached through (Relayed)
	Handshake  time.Time `json:"handshake,omitzero"`
	LatencyMS  float64   `json:"latency_ms,omitempty"`
	Updated    time.Time `json:"updated,omitzero"` // NetBird's last status change of this connection
}

// UnderlayTarget is the address to traceroute for the path under the tunnel: the peer's endpoint for a
// direct connection, the relay for a relayed one. Empty when there is no tunnel right now.
func (l Link) UnderlayTarget() string {
	if l.Status != "Connected" {
		return ""
	}
	if l.Type == "Relayed" {
		return l.Relay
	}
	host, _, err := net.SplitHostPort(l.Remote)
	if err != nil || net.ParseIP(host) == nil {
		return ""
	}
	return host
}

// Snapshot is one read of the status file.
type Snapshot struct {
	Time  time.Time       // file modification time
	Links map[string]Link // by mesh IP
}

type raw struct {
	Peers struct {
		Details []struct {
			FQDN             string    `json:"fqdn"`
			IP               string    `json:"netbirdIp"`
			Status           string    `json:"status"`
			LastStatusUpdate time.Time `json:"lastStatusUpdate"`
			ConnectionType   string    `json:"connectionType"`
			CandType         struct {
				Local  string `json:"local"`
				Remote string `json:"remote"`
			} `json:"iceCandidateType"`
			CandEndpoint struct {
				Local  string `json:"local"`
				Remote string `json:"remote"`
			} `json:"iceCandidateEndpoint"`
			Relay     string    `json:"relayAddress"`
			Handshake time.Time `json:"lastWireguardHandshake"`
			Latency   int64     `json:"latency"` // ns
		} `json:"details"`
	} `json:"peers"`
}

// Parse reads `netbird status --json` output.
func Parse(b []byte) (map[string]Link, error) {
	var r raw
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := map[string]Link{}
	for _, d := range r.Peers.Details {
		if d.IP == "" {
			continue
		}
		l := Link{MeshIP: d.IP, FQDN: d.FQDN, Status: d.Status, Updated: d.LastStatusUpdate}
		if d.Status == "Connected" {
			l.Type = d.ConnectionType
			l.LocalType, l.RemoteType = d.CandType.Local, d.CandType.Remote
			l.Local, l.Remote = d.CandEndpoint.Local, d.CandEndpoint.Remote
			if l.Type == "Relayed" {
				l.Relay = relayHost(d.Relay)
			}
			if d.Handshake.Year() > 2000 {
				l.Handshake = d.Handshake
			}
			l.LatencyMS = float64(d.Latency) / 1e6
		}
		out[d.IP] = l
	}
	return out, nil
}

// relayHost: "rels://relay.example.com:443" -> "relay.example.com".
func relayHost(s string) string {
	if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return strings.TrimSpace(s)
}

// Read reads the status file. Too old a file (the host's timer stopped) counts as an error: stale
// endpoints would send traceroutes to wrong places.
func Read(path string, maxAge time.Duration) (Snapshot, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return Snapshot{}, err
	}
	if age := time.Since(fi.ModTime()); maxAge > 0 && age > maxAge {
		return Snapshot{}, fmt.Errorf("status file is %s old", age.Round(time.Second))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Snapshot{}, err
	}
	links, err := Parse(b)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Time: fi.ModTime(), Links: links}, nil
}

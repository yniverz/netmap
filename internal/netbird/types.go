package netbird

import (
	"encoding/json"
	"strings"
	"time"
)

// Snapshot is one read of the management API. Field sets are deliberately minimal and
// contain no secrets (see package doc).
type Snapshot struct {
	FetchedAt time.Time `json:"fetched_at"`
	Peers     []Peer    `json:"peers"`
	Groups    []Group   `json:"groups"`
	Policies  []Policy  `json:"policies"`
	Routes    []Route   `json:"routes"`
	Networks  []Network `json:"networks"`
	Zones     []Zone    `json:"zones"`
	Services  []Service `json:"services"`
	// ProxyInstances: reverse-proxy instances with their hosts' addresses (GET /api/proxy-instances – only
	// servers that have it, e.g. the netmap author's NetBird fork; absent = nil)
	ProxyInstances []ProxyInstance `json:"proxy_instances,omitempty"`
	Missing        []string        `json:"missing,omitempty"`
}

// ProxyInstance is one reverse-proxy instance and the network addresses of the host it runs on.
type ProxyInstance struct {
	Cluster   string `json:"cluster"`
	Addresses []struct {
		IP string `json:"ip"` // prefix, e.g. 10.0.0.5/24
	} `json:"addresses"`
	Connected bool `json:"connected"`
}

type GroupRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Peer struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Hostname     string     `json:"hostname"`
	IP           string     `json:"ip"`
	DNSLabel     string     `json:"dns_label"`
	Connected    bool       `json:"connected"`
	LastSeen     time.Time  `json:"last_seen"`
	LoginExpired bool       `json:"login_expired"`
	OS           string     `json:"os"`
	Version      string     `json:"version"`
	Ephemeral    bool       `json:"ephemeral"`
	Groups       []GroupRef `json:"groups"`
	// ConnectionIP is the address management sees the peer connect from (its public address, or its LAN
	// address when management runs in the same network).
	ConnectionIP string `json:"connection_ip"`
	// NetworkAddresses are the peer's local interface addresses (CIDR), used to place it by subnet.
	NetworkAddresses []struct {
		NetIP string `json:"net_ip"`
	} `json:"network_addresses"`
}

type Group struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Peers []struct {
		ID string `json:"id"`
	} `json:"peers"`
	Resources []struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	} `json:"resources"`
}

type Resource struct {
	ID   string `json:"id"`
	Type string `json:"type"` // peer | host | subnet | domain
}

type PortRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

type PolicyRule struct {
	ID                  string      `json:"id"`
	Name                string      `json:"name"`
	Enabled             bool        `json:"enabled"`
	Action              string      `json:"action"`
	Bidirectional       bool        `json:"bidirectional"`
	Protocol            string      `json:"protocol"`
	Ports               []string    `json:"ports"`
	PortRanges          []PortRange `json:"port_ranges"`
	Sources             []GroupRef  `json:"sources"`
	Destinations        []GroupRef  `json:"destinations"`
	SourceResource      *Resource   `json:"sourceResource"`
	DestinationResource *Resource   `json:"destinationResource"`
}

type Policy struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Enabled     bool         `json:"enabled"`
	Rules       []PolicyRule `json:"rules"`
}

type Route struct {
	ID                  string   `json:"id"`
	NetworkID           string   `json:"network_id"`
	Description         string   `json:"description"`
	Enabled             bool     `json:"enabled"`
	Network             string   `json:"network"`
	Domains             []string `json:"domains"`
	Peer                string   `json:"peer"`
	PeerGroups          []string `json:"peer_groups"`
	Groups              []string `json:"groups"`
	AccessControlGroups []string `json:"access_control_groups"`
	Masquerade          bool     `json:"masquerade"`
	Metric              int      `json:"metric"`
}

type Network struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Description  string            `json:"description"`
	ResourceList []NetworkResource `json:"-"`
	RouterList   []NetworkRouter   `json:"-"`
}

type NetworkResource struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Address     string     `json:"address"`
	Type        string     `json:"type"`
	Enabled     bool       `json:"enabled"`
	Groups      []GroupRef `json:"groups"`
}

type NetworkRouter struct {
	ID         string   `json:"id"`
	Peer       string   `json:"peer"`
	PeerGroups []string `json:"peer_groups"`
	Enabled    bool     `json:"enabled"`
	Masquerade bool     `json:"masquerade"`
	Metric     int      `json:"metric"`
}

type Zone struct {
	ID                 string      `json:"id"`
	Name               string      `json:"name"`
	Domain             string      `json:"domain"`
	Enabled            bool        `json:"enabled"`
	DistributionGroups []string    `json:"distribution_groups"`
	Records            []DNSRecord `json:"records"`
}

type DNSRecord struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
}

// Service is a reverse-proxy service. Auth only keeps the enabled flags and SSO groups;
// targets keep no options except direct_upstream / path_rewrite.
type Service struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Domain  string `json:"domain"`
	Enabled bool   `json:"enabled"`
	Mode    string `json:"mode"`
	Private bool   `json:"private"`
	Cluster string `json:"proxy_cluster"`
	// ListenPort: the port a proxy instance of the cluster listens on for an L4 service (mode tcp/udp/tls)
	ListenPort         int `json:"listen_port"`
	AccessRestrictions struct {
		AllowedCIDRs []string `json:"allowed_cidrs"`
	} `json:"access_restrictions"`
	Auth struct {
		Bearer *struct {
			Enabled            bool     `json:"enabled"`
			DistributionGroups []string `json:"distribution_groups"`
		} `json:"bearer_auth"`
		Password *struct {
			Enabled bool `json:"enabled"`
		} `json:"password_auth"`
		PIN *struct {
			Enabled bool `json:"enabled"`
		} `json:"pin_auth"`
		Link *struct {
			Enabled bool `json:"enabled"`
		} `json:"link_auth"`
		Headers []struct {
			Enabled bool   `json:"enabled"`
			Header  string `json:"header"`
		} `json:"header_auths"`
	} `json:"auth"`
	AccessGroups   []string        `json:"access_groups"`
	Targets        []ServiceTarget `json:"targets"`
	PassHostHeader bool            `json:"pass_host_header"`
	Meta           struct {
		Status string `json:"status"`
	} `json:"meta"`
}

type ServiceTarget struct {
	Enabled      bool   `json:"enabled"`
	TargetID     string `json:"target_id"`
	TargetType   string `json:"target_type"` // peer | host | subnet | domain | cluster
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Path         string `json:"path"`
	Protocol     string `json:"protocol"`
	AccessAction string `json:"access_action"`
	Options      struct {
		DirectUpstream bool   `json:"direct_upstream"`
		PathRewrite    string `json:"path_rewrite"`
		// CustomHeaders keeps only the next-hop header of a header-routed proxy (detour); every other header –
		// keys and secrets among them – is dropped while reading
		CustomHeaders NextHop `json:"custom_headers"`
	} `json:"options"`
}

// NextHopHeader is the header a header-routed reverse proxy in front of the real backend reads (detour).
const NextHopHeader = "X-Detour-Target"

// NextHop is the value of NextHopHeader in a target's custom headers ("" = none). Only that header is kept.
type NextHop string

func (n *NextHop) UnmarshalJSON(b []byte) error {
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		*n = ""
		return nil
	}
	for k, v := range m {
		if strings.EqualFold(k, NextHopHeader) {
			*n = NextHop(v)
		}
	}
	return nil
}

func (n NextHop) MarshalJSON() ([]byte, error) {
	if n == "" {
		return []byte("null"), nil
	}
	return json.Marshal(map[string]string{NextHopHeader: string(n)})
}

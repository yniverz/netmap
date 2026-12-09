package paths

// a made-up network: three home sites with probes, a VPS as public entry, services behind a proxy in site "a"

func fixture() (*Topology, []Probe) {
	t := &Topology{
		Sites: []*Site{
			{ID: "a", Label: "Alpha", PublicIP: "203.0.113.10", PublicCheck: "ping", Router: "a-router", Gateways: []string{"a-gw1", "a-gw2"}, Ranges: []string{"10.10.0.0/16"}},
			{ID: "b", Label: "Beta", PublicIP: "203.0.113.20", PublicCheck: "ping", Router: "b-router", Gateways: []string{"b-gw"}, Ranges: []string{"10.20.0.0/16"}},
			{ID: "c", Label: "Gamma", PublicIP: "203.0.113.30", PublicCheck: "ping", Router: "c-router", Gateways: []string{"c-gw"}, Ranges: []string{"192.168.30.0/24"}},
			{ID: "v", Label: "VPS", PublicIP: "198.51.100.5", External: true},
		},
		Hosts: map[string]*Host{
			"a-router":  {ID: "a-router", Label: "router A", Site: "a", Kind: "router", Address: "10.10.0.1", Role: RoleInfra},
			"a-gw1":     {ID: "a-gw1", Label: "gw A1", Site: "a", Kind: "peer", Address: "10.10.4.2", MeshIP: "100.64.0.2", Role: RoleInfra, Gateway: true},
			"a-gw2":     {ID: "a-gw2", Label: "gw A2", Site: "a", Kind: "peer", Address: "10.10.4.3", MeshIP: "100.64.0.3", Role: RoleInfra, Gateway: true},
			"proxyhost": {ID: "proxyhost", Label: "proxy host", Site: "a", Kind: "peer", Address: "10.10.4.10", MeshIP: "100.64.0.10", Role: RoleInfra},
			"apps":      {ID: "apps", Label: "apps", Site: "a", Kind: "device", Address: "10.10.4.20", Role: RoleInfra},
			"nas":       {ID: "nas", Label: "nas", Site: "a", Kind: "device", Address: "10.10.4.30", Role: RoleInfra},
			"game":      {ID: "game", Label: "game pc", Site: "a", Kind: "device", Address: "10.10.4.40", Role: RoleIntermittent},
			"b-router":  {ID: "b-router", Label: "router B", Site: "b", Kind: "router", Address: "10.20.0.1", Role: RoleInfra},
			"b-gw":      {ID: "b-gw", Label: "gw B", Site: "b", Kind: "peer", Address: "10.20.1.2", MeshIP: "100.64.1.2", Role: RoleInfra, Gateway: true},
			"pbx":       {ID: "pbx", Label: "pbx", Site: "b", Kind: "device", Address: "10.20.1.50", Role: RoleInfra},
			"c-router":  {ID: "c-router", Label: "router C", Site: "c", Kind: "router", Address: "192.168.30.1", Role: RoleInfra},
			"c-gw":      {ID: "c-gw", Label: "gw C", Site: "c", Kind: "peer", Address: "192.168.30.2", MeshIP: "100.64.2.2", Role: RoleInfra, Gateway: true},
			"edge":      {ID: "edge", Label: "edge", Site: "v", Kind: "peer", MeshIP: "100.64.9.1", Role: RoleInfra},
			"laptop":    {ID: "laptop", Label: "laptop", Kind: "peer", MeshIP: "100.64.5.5", Role: RoleClient},
		},
		Entry:    []string{"edge", "proxyhost"},
		Clusters: map[string][]string{"main.proxy.example": {"proxyhost"}},
		Anchors:  []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"},
	}
	t.Services = []*Service{
		{Domain: "app.example.com", Cluster: "main.proxy.example", Mode: "http", Auth: "none", Reaches: true, Monitor: true, Instance: []string{"proxyhost"},
			Backend: &Backend{Host: "apps", Addr: "10.10.4.20", Port: 3000, Proto: "http"}},
		{Domain: "files.example.com", Cluster: "main.proxy.example", Mode: "http", Auth: "none", Reaches: true, Monitor: true, Instance: []string{"proxyhost"},
			Backend: &Backend{Host: "nas", Addr: "10.10.4.30", Port: 80, Proto: "http"}},
		{Domain: "admin.example.com", Cluster: "main.proxy.example", Mode: "http", Auth: "sso", Monitor: true, Instance: []string{"proxyhost"},
			Backend: &Backend{Host: "apps", Addr: "10.10.4.20", Port: 9000, Proto: "http"}},
		{Domain: "pbx.example.com", Cluster: "main.proxy.example", Mode: "http", Auth: "none", Reaches: true, Monitor: true, Instance: []string{"proxyhost"},
			Backend: &Backend{Host: "pbx", Addr: "10.20.1.50", Port: 80, Proto: "http"}},
	}
	t.Index()
	probes := []Probe{
		{Name: "a1", Site: "a", MeshIP: "100.64.0.20", LANIPs: []string{"10.10.4.50"}, Brain: true},
		{Name: "a2", Site: "a", MeshIP: "100.64.0.21", LANIPs: []string{"10.10.4.51"}},
		{Name: "b1", Site: "b", MeshIP: "100.64.1.20", LANIPs: []string{"10.20.1.60"}},
		{Name: "c1", Site: "c", MeshIP: "100.64.2.20", LANIPs: []string{"192.168.30.60"}},
		{Name: "c2", Site: "c", MeshIP: "100.64.2.21", LANIPs: []string{"192.168.30.61"}},
		{Name: "v1", Site: "v", MeshIP: "100.64.9.20", Host: "edge"},
	}
	return t, probes
}

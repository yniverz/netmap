package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // NETMAP_TZ works in the distroless image too

	"github.com/yniverz/netmap/internal/analyst"
	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/monitor"
	"github.com/yniverz/netmap/internal/nbstatus"
	"github.com/yniverz/netmap/internal/netbird"
	"github.com/yniverz/netmap/internal/overlay"
	"github.com/yniverz/netmap/internal/probe"
	"github.com/yniverz/netmap/internal/proxmox"
	"github.com/yniverz/netmap/internal/server"
	"github.com/yniverz/netmap/web"
)

var version = "dev"

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func secret(name string) (string, error) {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v, nil
	}
	if f := strings.TrimSpace(os.Getenv(name + "_FILE")); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return "", nil
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "healthcheck":
			os.Exit(healthcheck())
		case "version", "--version", "-v":
			fmt.Println(version)
			return
		case "probe":
			log := slog.New(slog.NewTextHandler(os.Stderr, nil))
			if err := runProbe(log); err != nil {
				log.Error("probe stopped", "err", err)
				os.Exit(1)
			}
			return
		case "analyst":
			log := slog.New(slog.NewTextHandler(os.Stderr, nil))
			if err := runWorker(log); err != nil {
				log.Error("analyst worker stopped", "err", err)
				os.Exit(1)
			}
			return
		case "trace", "ping":
			if len(os.Args) != 3 {
				fmt.Fprintf(os.Stderr, "usage: netmap %s <host>\n", os.Args[1])
				os.Exit(2)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if os.Args[1] == "ping" {
				r := checks.Run(ctx, checks.Spec{ID: "cli", Kind: checks.Ping, Target: os.Args[2]})
				fmt.Printf("%d/%d answers, min %.1f / median %.1f / max %.1f ms %s\n", r.Received, r.Sent, r.Min, r.Med, r.Max, r.Error)
				return
			}
			rt := checks.RunTrace(ctx, checks.Spec{ID: "cli", Kind: checks.Trace, Target: os.Args[2]})
			for _, h := range rt.Hops {
				if h.IP == "" {
					fmt.Printf("%2d  *\n", h.TTL)
					continue
				}
				fmt.Printf("%2d  %-15s %7.1f ms  %s\n", h.TTL, h.IP, h.RTT, h.Name)
			}
			fmt.Printf("reached: %v %s\n", rt.Reached, rt.Error)
			return
		case "validate":
			if len(os.Args) != 3 {
				fmt.Fprintln(os.Stderr, "usage: netmap validate <overlay.yaml>")
				os.Exit(2)
			}
			b, err := os.ReadFile(os.Args[2])
			if err == nil {
				_, err = overlay.Parse(b)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			fmt.Println("overlay ok")
			return
		}
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("netmap stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	url := env("NETMAP_NETBIRD_URL", "")
	if url == "" {
		return errors.New("NETMAP_NETBIRD_URL is required (your NetBird management URL)")
	}
	token, err := secret("NETMAP_NETBIRD_TOKEN")
	if err != nil {
		return err
	}
	if token == "" {
		return server.ErrNoToken
	}
	proxyKey, err := secret("NETMAP_PROXY_KEY")
	if err != nil {
		return err
	}
	nb, err := netbird.New(url, token)
	if err != nil {
		return err
	}
	interval, err := time.ParseDuration(env("NETMAP_SYNC_INTERVAL", "60s"))
	if err != nil || interval < 10*time.Second {
		return fmt.Errorf("NETMAP_SYNC_INTERVAL must be a duration of at least 10s")
	}
	data := env("NETMAP_DATA", "./data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		return err
	}
	var pve *proxmox.Client
	pveCfg, err := secret("NETMAP_PROXMOX")
	if err != nil {
		return err
	}
	if pveCfg != "" {
		sources, err := proxmox.Parse(pveCfg)
		if err != nil {
			return err
		}
		if pve, err = proxmox.New(sources, env("NETMAP_PROXMOX_PROXY", "")); err != nil {
			return err
		}
		names := make([]string, len(sources))
		for i, s := range sources {
			names[i] = s.Name
		}
		log.Info("Proxmox sources", "clusters", strings.Join(names, ", "))
	}
	var mon *monitor.Monitor
	if env("NETMAP_MONITOR", "on") != "off" {
		var nets []netip.Prefix
		for _, c := range strings.Split(env("NETMAP_LOCAL_NETS", ""), ",") {
			if c = strings.TrimSpace(c); c != "" {
				p, err := netip.ParsePrefix(c)
				if err != nil {
					return fmt.Errorf("NETMAP_LOCAL_NETS: %w", err)
				}
				nets = append(nets, p)
			}
		}
		probesCfg, err := secret("NETMAP_PROBES")
		if err != nil {
			return err
		}
		probes := map[string]string{}
		for _, part := range strings.Split(probesCfg, ";") {
			if part = strings.TrimSpace(part); part == "" {
				continue
			}
			name, tok, ok := strings.Cut(part, "=")
			if !ok || name == "" || len(tok) < 24 {
				return fmt.Errorf("NETMAP_PROBES: entries are name=token (token at least 24 characters)")
			}
			probes[strings.TrimSpace(name)] = strings.TrimSpace(tok)
		}
		var mirror []string // probes that also repeat the public / mesh checks (a second vantage point)
		for _, p := range strings.Split(env("NETMAP_PROBES_MIRROR", ""), ",") {
			if p = strings.TrimSpace(p); p == "" {
				continue
			}
			if _, ok := probes[p]; !ok {
				return fmt.Errorf("NETMAP_PROBES_MIRROR: %q is not in NETMAP_PROBES", p)
			}
			mirror = append(mirror, p)
		}
		var notifier monitor.Notifier
		tgToken, err := secret("NETMAP_TELEGRAM_TOKEN")
		if err != nil {
			return err
		}
		if tgToken != "" {
			chat := env("NETMAP_TELEGRAM_CHAT", "")
			if chat == "" {
				return errors.New("NETMAP_TELEGRAM_CHAT is required with NETMAP_TELEGRAM_TOKEN")
			}
			notifier = &monitor.Telegram{Token: tgToken, ChatID: chat}
			log.Info("notifications via Telegram")
		}
		if v := env("NETMAP_DNS", ""); v != "" { // e.g. 1.1.1.1,1.0.0.1: checks see what the outside sees
			if err := checks.SetDNS(strings.Split(v, ",")); err != nil {
				return fmt.Errorf("NETMAP_DNS: %w", err)
			}
			log.Info("checks resolve names via public DNS first", "servers", checks.DNSServers())
		}
		loc := time.Local
		if tz := env("NETMAP_TZ", ""); tz != "" { // daily patterns follow this clock (e.g. Europe/Berlin)
			if loc, err = time.LoadLocation(tz); err != nil {
				return fmt.Errorf("NETMAP_TZ: %w", err)
			}
		}
		mon = monitor.New(monitor.Config{DataDir: data, LocalNets: nets, Probes: probes, Mirror: mirror, Log: log, Notifier: notifier,
			PublicURL: env("NETMAP_PUBLIC_URL", ""), Location: loc})
		log.Info("monitoring on", "local_nets", env("NETMAP_LOCAL_NETS", "-"), "probes", len(probes), "mirror", strings.Join(mirror, ","))
	}
	webFS, err := fs.Sub(web.Files, "static")
	if err != nil {
		return err
	}
	srv := server.New(server.Config{
		NetBird:       nb,
		Proxmox:       pve,
		Monitor:       mon,
		OverlayPath:   env("NETMAP_OVERLAY", data+"/overlay.yaml"),
		OverlayInline: os.Getenv("NETMAP_OVERLAY_YAML"),
		DataDir:       data,
		SyncInterval:  interval,
		ProxyKey:      proxyKey,
		Version:       version,
		Web:           webFS,
		Log:           log,
	})
	if proxyKey == "" {
		log.Warn("NETMAP_PROXY_KEY is not set: anyone who can reach this port sees the whole network map")
	}
	an, err := newAnalyst(log, mon, srv, nb, pve, data)
	if err != nil {
		return err
	}
	if an != nil {
		srv.SetAnalyst(an)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go srv.Run(ctx)
	if an != nil {
		go an.Run(ctx)
	}
	if mon != nil {
		go mon.Run(ctx)
		if path := env("NETMAP_NETBIRD_STATUS", ""); path != "" {
			// `netbird status --json` of the host's NetBird client, refreshed by a host timer (see docs):
			// gives the underlay traceroutes their targets
			go readLinks(ctx, log, mon, path)
		}
	}

	addr := env("NETMAP_LISTEN", ":8080")
	hs := &http.Server{Addr: addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Info("netmap listening", "addr", addr, "version", version)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func runProbe(log *slog.Logger) error {
	if v := env("NETMAP_DNS", ""); v != "" {
		if err := checks.SetDNS(strings.Split(v, ",")); err != nil {
			return fmt.Errorf("NETMAP_DNS: %w", err)
		}
	}
	server := env("NETMAP_SERVER", "")
	if server == "" {
		return errors.New("NETMAP_SERVER is required (the netmap server's URL)")
	}
	tok, err := secret("NETMAP_PROBE_TOKEN")
	if err != nil {
		return err
	}
	if tok == "" {
		return errors.New("NETMAP_PROBE_TOKEN or NETMAP_PROBE_TOKEN_FILE is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("netmap probe", "server", server, "version", version)
	// NETMAP_LOCAL_NETS: the private networks the probe sits in – a mirror probe repeats everything there
	(&probe.Probe{Server: server, Token: tok, Local: env("NETMAP_LOCAL_NETS", ""), Log: log}).Run(ctx)
	return nil
}

func healthcheck() int {
	addr := env("NETMAP_LISTEN", ":8080")
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	c := &http.Client{Timeout: 4 * time.Second}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func readLinks(ctx context.Context, log *slog.Logger, mon *monitor.Monitor, path string) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	lastErr := "-"
	for {
		snap, err := nbstatus.Read(path, 3*time.Minute)
		mon.SetLinks(snap, err)
		e := ""
		if err != nil {
			e = err.Error()
		}
		if e != lastErr {
			if err != nil {
				log.Warn("NetBird status file not usable: no underlay traceroutes", "path", path, "err", err)
			} else {
				log.Info("NetBird status file read", "path", path, "peers", len(snap.Links))
			}
			lastErr = e
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// newAnalyst reads the NETMAP_ANALYST* settings (nil = off).
func newAnalyst(log *slog.Logger, mon *monitor.Monitor, srv *server.Server, nb *netbird.Client, pve *proxmox.Client, data string) (*analyst.Analyst, error) {
	mode := env("NETMAP_ANALYST", "off")
	if mode == "off" {
		return nil, nil
	}
	if mode != "on" && mode != "manual" {
		return nil, errors.New("NETMAP_ANALYST must be on, manual or off")
	}
	if mon == nil {
		return nil, errors.New("NETMAP_ANALYST needs monitoring (NETMAP_MONITOR)")
	}
	backends := map[string]analyst.Backend{}
	if cfg := env("NETMAP_ANALYST_LOCAL", ""); cfg != "" {
		l, err := analyst.ParseLocal("local", cfg)
		if err != nil {
			return nil, fmt.Errorf("NETMAP_ANALYST_LOCAL: %w", err)
		}
		if k, err := secret("NETMAP_ANALYST_LOCAL_KEY"); err != nil {
			return nil, err
		} else {
			l.Key = k
		}
		backends["local"] = l
	}
	workerTok, err := secret("NETMAP_ANALYST_WORKER_TOKEN")
	if err != nil {
		return nil, err
	}
	if workerTok != "" {
		if len(workerTok) < 24 {
			return nil, errors.New("NETMAP_ANALYST_WORKER_TOKEN must be at least 24 characters")
		}
		// the worker runs Claude Code; evidence leaves the network, so names are replaced unless switched off
		backends["claude"] = &analyst.Remote{ID: "claude", Pseudo: env("NETMAP_ANALYST_CLAUDE_PSEUDONYMIZE", "on") != "off"}
	}
	var order []analyst.Backend
	for _, n := range strings.Split(env("NETMAP_ANALYST_ORDER", "local,claude"), ",") {
		if b, ok := backends[strings.TrimSpace(n)]; ok {
			order = append(order, b)
			delete(backends, strings.TrimSpace(n))
		}
	}
	if len(order) == 0 {
		return nil, errors.New("NETMAP_ANALYST: no backend – set NETMAP_ANALYST_LOCAL and/or NETMAP_ANALYST_WORKER_TOKEN (and NETMAP_ANALYST_ORDER)")
	}
	dur := func(k, def string) (time.Duration, error) {
		d, err := time.ParseDuration(env(k, def))
		if err != nil {
			return 0, fmt.Errorf("%s: %w", k, err)
		}
		return d, nil
	}
	fallback, err := dur("NETMAP_ANALYST_FALLBACK_AFTER", "30m")
	if err != nil {
		return nil, err
	}
	openAfter, err := dur("NETMAP_ANALYST_OPEN_AFTER", "15m")
	if err != nil {
		return nil, err
	}
	perHour := 6
	fmt.Sscanf(env("NETMAP_ANALYST_PER_HOUR", "6"), "%d", &perHour)
	loc := time.Local
	if tz := env("NETMAP_TZ", ""); tz != "" {
		if loc, err = time.LoadLocation(tz); err != nil {
			return nil, err
		}
	}
	cfg := analyst.Config{DataDir: data, Backends: order, FallbackAfter: fallback, OpenAfter: openAfter, MaxPerHour: perHour,
		WorkerToken: workerTok, Location: loc, Monitor: mon, Model: srv.Model, Log: log, Auto: mode == "on"}
	srcs := env("NETMAP_ANALYST_SOURCES", "netbird,proxmox")
	if strings.Contains(srcs, "netbird") {
		cfg.NetBird = nb
	}
	if strings.Contains(srcs, "proxmox") && pve != nil {
		cfg.Proxmox = pve
	}
	an, err := analyst.New(cfg)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, b := range order {
		names = append(names, b.Name())
	}
	log.Info("incident analysis on", "mode", mode, "backends", strings.Join(names, " → "), "fallback_after", fallback)
	return an, nil
}

// runWorker: `netmap analyst` fetches analysis jobs from netmap and answers them with Claude Code.
func runWorker(log *slog.Logger) error {
	server := env("NETMAP_SERVER", "")
	if server == "" {
		return errors.New("NETMAP_SERVER is required (the netmap server's URL)")
	}
	tok, err := secret("NETMAP_ANALYST_TOKEN")
	if err != nil {
		return err
	}
	if tok == "" {
		return errors.New("NETMAP_ANALYST_TOKEN or NETMAP_ANALYST_TOKEN_FILE is required")
	}
	if ct, err := secret("CLAUDE_CODE_OAUTH_TOKEN"); err != nil {
		return err
	} else if ct != "" {
		os.Setenv("CLAUDE_CODE_OAUTH_TOKEN", ct) // _FILE variant: hand it to the CLI as the variable it knows
	}
	to, err := time.ParseDuration(env("NETMAP_CLAUDE_TIMEOUT", "10m"))
	if err != nil {
		return fmt.Errorf("NETMAP_CLAUDE_TIMEOUT: %w", err)
	}
	cl := &analyst.Claude{Bin: env("NETMAP_CLAUDE_BIN", "claude"), Model: env("NETMAP_CLAUDE_MODEL", "sonnet"),
		Effort: env("NETMAP_CLAUDE_EFFORT", ""), Timeout: to}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("netmap analyst worker", "server", server, "model", cl.Model, "version", version)
	return (&analyst.Worker{Server: server, Token: tok, Claude: cl, Log: log}).Run(ctx)
}

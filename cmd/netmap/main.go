package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // NETMAP_TZ works in the distroless image too

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/llm"
	"github.com/yniverz/netmap/internal/netbird"
	"github.com/yniverz/netmap/internal/notify"
	"github.com/yniverz/netmap/internal/overlay"
	"github.com/yniverz/netmap/internal/paths"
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
		case "worker":
			log := slog.New(slog.NewTextHandler(os.Stderr, nil))
			if err := runWorker(log); err != nil {
				log.Error("worker stopped", "err", err)
				os.Exit(1)
			}
			return
		case "probe":
			log := slog.New(slog.NewTextHandler(os.Stderr, nil))
			if err := runProbe(log); err != nil {
				log.Error("probe stopped", "err", err)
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
	var core *paths.Core
	if env("NETMAP_MONITOR", "on") != "off" {
		if core, err = newCore(log); err != nil {
			return err
		}
	}
	webFS, err := fs.Sub(web.Files, "static")
	if err != nil {
		return err
	}
	srv := server.New(server.Config{
		NetBird:       nb,
		Proxmox:       pve,
		Core:          core,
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go srv.Run(ctx)
	if core != nil {
		go core.Run(ctx)
		defer core.Close()
		self := env("NETMAP_PROBE_NAME", "core")
		p := &probe.Probe{Transport: probe.Local{Core: core, Name: self}, Version: version, Log: log.With("probe", self),
			Facts: &probe.Gatherer{NetBirdStatus: env("NETMAP_NETBIRD_STATUS", "")}}
		go p.Run(ctx)
		if pl := env("NETMAP_PEER_LISTEN", ":8471"); pl != "off" {
			// probes report here over the mesh and ask the core's peer status (nothing else is served)
			mux := http.NewServeMux()
			core.ProbeRoutes(mux)
			mux.Handle("GET /peer", probe.PeerHandler(self, env("NETMAP_SITE", ""), core.PeerKey, version))
			go func() {
				ps := &http.Server{Addr: pl, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
				go func() { <-ctx.Done(); ps.Close() }()
				log.Info("peer port listening", "addr", pl)
				if err := ps.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Error("peer port", "err", err)
				}
			}()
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

func newCore(log *slog.Logger) (*paths.Core, error) {
	probesCfg, err := secret("NETMAP_PROBES")
	if err != nil {
		return nil, err
	}
	probes := map[string]paths.ProbeConfig{}
	for _, part := range strings.Split(probesCfg, ";") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		name, tok, ok := strings.Cut(part, "=")
		name, site, _ := strings.Cut(strings.TrimSpace(name), "@")
		if !ok || name == "" || len(strings.TrimSpace(tok)) < 24 {
			return nil, fmt.Errorf("NETMAP_PROBES: entries are name[@site]=token (token at least 24 characters)")
		}
		probes[name] = paths.ProbeConfig{Site: site, Token: strings.TrimSpace(tok)}
	}
	cfg := paths.Config{DataDir: env("NETMAP_DATA", "./data"), Probes: probes, SelfName: env("NETMAP_PROBE_NAME", "core"),
		SelfSite: env("NETMAP_SITE", ""), PublicURL: env("NETMAP_PUBLIC_URL", ""), Version: version, Log: log}
	tgToken, err := secret("NETMAP_TELEGRAM_TOKEN")
	if err != nil {
		return nil, err
	}
	if tgToken != "" {
		chat := env("NETMAP_TELEGRAM_CHAT", "")
		if chat == "" {
			return nil, errors.New("NETMAP_TELEGRAM_CHAT is required with NETMAP_TELEGRAM_TOKEN")
		}
		cfg.Notifier = &notify.Telegram{Token: tgToken, ChatID: chat}
		if env("NETMAP_SHARE_NOTIFY", "on") != "off" {
			// probes keep these to report a missing core themselves
			cfg.Share = &paths.NotifyShare{TelegramToken: tgToken, TelegramChat: chat}
		}
		log.Info("notifications via Telegram")
	}
	if v := env("NETMAP_DNS", ""); v != "" { // e.g. 1.1.1.1,1.0.0.1: checks see what the outside sees
		if err := checks.SetDNS(strings.Split(v, ",")); err != nil {
			return nil, fmt.Errorf("NETMAP_DNS: %w", err)
		}
	}
	if tz := env("NETMAP_TZ", ""); tz != "" {
		loc, err := time.LoadLocation(tz)
		if err != nil {
			return nil, fmt.Errorf("NETMAP_TZ: %w", err)
		}
		time.Local = loc
	}
	if p, err := strconv.Atoi(strings.TrimPrefix(env("NETMAP_PEER_LISTEN", ":8471"), ":")); err == nil {
		cfg.PeerPort = p
	}
	cfg.QuietLoss = env("NETMAP_NOTIFY_LOSS", "on") == "off"
	if v := env("NETMAP_NOTIFY_LATENCY_MS", ""); v != "" {
		ms, err := strconv.ParseFloat(v, 64)
		if err != nil || ms < 0 {
			return nil, fmt.Errorf("NETMAP_NOTIFY_LATENCY_MS: a number of milliseconds")
		}
		cfg.NotifyLatency = ms
	}
	if err := configureLLM(&cfg, log); err != nil {
		return nil, err
	}
	b, err := paths.New(cfg)
	if err != nil {
		return nil, err
	}
	log.Info("monitoring on", "probes", len(probes), "self", cfg.SelfName)
	return b, nil
}

// configureLLM: the language models that place routers whose names no rule reads, in NETMAP_LLM order
// (default openai,worker,api; "off" = none): "openai" = a server with the OpenAI chat API (NETMAP_LLM_URL,
// NETMAP_LLM_KEY, NETMAP_LLM_MODEL), "worker" = a `netmap worker` container with Claude Code
// (NETMAP_WORKER_TOKEN), "api" = the Claude API (NETMAP_ANTHROPIC_API_KEY, model NETMAP_LLM_MODEL).
func configureLLM(cfg *paths.Config, log *slog.Logger) error {
	order := env("NETMAP_LLM", "openai,worker,api")
	if order == "off" {
		return nil
	}
	wtok, err := secret("NETMAP_WORKER_TOKEN")
	if err != nil {
		return err
	}
	key, err := secret("NETMAP_ANTHROPIC_API_KEY")
	if err != nil {
		return err
	}
	var chain llm.Chain
	var names []string
	for _, b := range strings.Split(order, ",") {
		switch strings.TrimSpace(b) {
		case "openai":
			u := env("NETMAP_LLM_URL", "")
			if u == "" {
				continue
			}
			if env("NETMAP_LLM_MODEL", "") == "" {
				return errors.New("NETMAP_LLM_URL needs NETMAP_LLM_MODEL")
			}
			lkey, err := secret("NETMAP_LLM_KEY")
			if err != nil {
				return err
			}
			chain = append(chain, &llm.OpenAI{URL: u, Key: lkey, Model: env("NETMAP_LLM_MODEL", "")})
		case "worker":
			if wtok == "" {
				continue
			}
			if len(wtok) < 24 {
				return errors.New("NETMAP_WORKER_TOKEN: at least 24 characters")
			}
			cfg.Worker = &llm.Queue{Token: wtok}
			chain = append(chain, cfg.Worker)
		case "api":
			if key == "" {
				continue
			}
			chain = append(chain, &llm.API{Key: key, Model: env("NETMAP_LLM_MODEL", llm.DefaultModel)})
		case "":
		default:
			return fmt.Errorf("NETMAP_LLM: %q is not openai, worker, api or off", b)
		}
		names = append(names, strings.TrimSpace(b))
	}
	if len(chain) > 0 {
		cfg.LLM = chain
		log.Info("router names a rule can't read go to a language model", "order", strings.Join(names, ","))
	}
	return nil
}

// runWorker: answers the core's language-model questions with the Claude Code CLI.
func runWorker(log *slog.Logger) error {
	tok, err := secret("NETMAP_WORKER_TOKEN")
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	w := &llm.Worker{Server: env("NETMAP_SERVER", ""), Token: tok, Log: log,
		Claude: &llm.Claude{Bin: env("NETMAP_CLAUDE_BIN", "claude"), Model: env("NETMAP_CLAUDE_MODEL", llm.DefaultModel)}}
	log.Info("netmap worker", "core", w.Server, "model", w.Claude.Model, "version", version)
	return w.Run(ctx)
}

func runProbe(log *slog.Logger) error {
	if v := env("NETMAP_DNS", ""); v != "" {
		if err := checks.SetDNS(strings.Split(v, ",")); err != nil {
			return fmt.Errorf("NETMAP_DNS: %w", err)
		}
	}
	var bases []string
	for _, b := range strings.Split(env("NETMAP_SERVER", ""), ",") {
		if b = strings.TrimSpace(b); b != "" {
			bases = append(bases, b)
		}
	}
	if len(bases) == 0 {
		return errors.New("NETMAP_SERVER is required: the core's URLs, mesh address first (http://<mesh-ip>:8471,https://netmap.example.com)")
	}
	tok, err := secret("NETMAP_PROBE_TOKEN")
	if err != nil {
		return err
	}
	if tok == "" {
		return errors.New("NETMAP_PROBE_TOKEN or NETMAP_PROBE_TOKEN_FILE is required")
	}
	state := env("NETMAP_STATE", "./probe-state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	host, _ := os.Hostname()
	wd := &probe.Watchdog{Name: env("NETMAP_PROBE_NAME", host), Version: version, StateDir: state, Log: log}
	wd.Load()
	p := &probe.Probe{Transport: &probe.HTTP{Bases: bases, Token: tok, Client: &http.Client{Timeout: 25 * time.Second}},
		Version: version, Log: log, OnContact: wd.OnContact, OnTasks: func(r paths.TaskResponse) {
			wd.Name = r.Probe
			wd.OnTasks(r)
		}, Facts: &probe.Gatherer{NetBirdStatus: env("NETMAP_NETBIRD_STATUS", "")}}
	if pl := env("NETMAP_PEER_LISTEN", ":8471"); pl != "off" {
		ps := &http.Server{Addr: pl, Handler: wd.Handler(), ReadHeaderTimeout: 10 * time.Second}
		go func() { <-ctx.Done(); ps.Close() }()
		go func() {
			if err := ps.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("peer port", "err", err)
			}
		}()
	}
	go wd.Run(ctx)
	log.Info("netmap probe", "core", strings.Join(bases, ", "), "version", version)
	p.Run(ctx)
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

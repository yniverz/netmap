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
	"strings"
	"syscall"
	"time"

	"github.com/yniverz/netmap/internal/netbird"
	"github.com/yniverz/netmap/internal/overlay"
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
	webFS, err := fs.Sub(web.Files, "static")
	if err != nil {
		return err
	}
	srv := server.New(server.Config{
		NetBird:       nb,
		Proxmox:       pve,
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

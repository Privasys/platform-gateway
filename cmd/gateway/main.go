package main

import (
	"context"
	"crypto/x509"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Privasys/platform-gateway/internal/certloader"
	"github.com/Privasys/platform-gateway/internal/certmgr"
	"github.com/Privasys/platform-gateway/internal/config"
	"github.com/Privasys/platform-gateway/internal/health"
	"github.com/Privasys/platform-gateway/internal/proxy"
	"github.com/Privasys/platform-gateway/internal/quarantine"
	"github.com/Privasys/platform-gateway/internal/routetable"
	routesync "github.com/Privasys/platform-gateway/internal/sync"
	"github.com/Privasys/platform-gateway/internal/terminate"
	"github.com/Privasys/platform-gateway/internal/tunnel"
)

// Set at build time via -ldflags
var (
	Version   = "dev"
	GitCommit = "unknown"
	BuildTime = "unknown"
)

func main() {
	log.Printf("platform-gateway %s (commit=%s built=%s)", Version, GitCommit, BuildTime)

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Route table
	table := routetable.New()

	// Open traffic per host, cut the moment its route turns quarantined
	tracker := quarantine.NewTracker()
	table.OnQuarantine(func(host string) { tracker.CutHost(host) })

	// Route syncer
	syncer := routesync.New(table, cfg.ManagementURL, cfg.AuthToken, cfg.PollInterval)

	// Health/metrics server
	healthSrv := health.New(table, syncer, cfg.HealthToken)
	httpSrv := &http.Server{
		Addr:         cfg.HealthAddr,
		Handler:      healthSrv.Handler(),
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
	}

	// Upstream dialer: TCP, or a stream on the enclave's tunnel for
	// "tunnel:<enclave_id>" routes. Without -tunnels the registry stays
	// empty and such routes fail to dial.
	tunnels := tunnel.NewRegistry()
	dialer := &tunnel.Dialer{Registry: tunnels}
	var tunnelAcceptor *tunnel.Acceptor

	// Optional terminate-mode handler. Enabled when wildcard cert paths
	// are configured. Reloads on SIGHUP via certloader's signal handler.
	var terminator proxy.Terminator
	var forget func(routetable.Route)
	if cfg.TLSCertPath != "" {
		loader, err := certloader.New(cfg.TLSCertPath, cfg.TLSKeyPath)
		if err != nil {
			log.Fatalf("certloader: %v", err)
		}
		// Required in terminate mode (config.validate): every enclave
		// certificate is checked against it.
		caBytes, err := os.ReadFile(cfg.UpstreamCA)
		if err != nil {
			log.Fatalf("read upstream-ca %s: %v", cfg.UpstreamCA, err)
		}
		caPool := x509.NewCertPool()
		if !caPool.AppendCertsFromPEM(caBytes) {
			log.Fatalf("upstream-ca: no certificates parsed from %s", cfg.UpstreamCA)
		}
		// Certificate resolution per ClientHello: the platform wildcard only.
		// An adopter hostname is spliced to its enclave, which holds its own
		// certificate; the gateway never issues for one.
		resolver, err := certmgr.New(certmgr.Options{Wildcard: loader})
		if err != nil {
			log.Fatalf("certmgr: %v", err)
		}
		if cfg.ACMECacheDir != "" {
			log.Printf("ignoring -acme-cache %s: adopter hostnames are served by their enclave (direct mode), the gateway no longer issues for them", cfg.ACMECacheDir)
		}
		th := terminate.New(terminate.Options{
			TLSConfig:   resolver.TLSConfig(),
			DialTimeout: cfg.DialTimeout,
			IdleTimeout: cfg.IdleTimeout,
			CACertPool:  caPool,
			CORSOrigins: splitAndTrim(cfg.CORSOrigins),
			AppDomains:  splitAndTrim(cfg.AppDomains),
			Lookup:      table.Lookup,
			Superseded:  table.Superseded,
			Tracker:     tracker,
			Dial:        dialer.DialUpstream,
		})
		terminator = th
		forget = th.Forget
		if cfg.Tunnels {
			tunnelAcceptor = tunnel.NewAcceptor(resolver.TLSConfig(),
				tunnel.NewMgmtAuthorizer(cfg.ManagementURL, cfg.AuthToken), tunnels)
			log.Printf("enclave tunnels enabled (ALPN %s)", tunnel.ALPN)
		}
		log.Printf("terminate mode enabled (cert=%s key=%s upstream-ca=%q cors=%q)", cfg.TLSCertPath, cfg.TLSKeyPath, cfg.UpstreamCA, cfg.CORSOrigins)
	} else {
		log.Printf("terminate mode disabled (no -tls-cert configured); every connection will be spliced")
	}

	// A route that leaves the table or moves elsewhere takes its open
	// connections with it, spliced and terminated alike: a client that keeps
	// a connection open must not go on reaching the place its host has moved
	// away from. Then the terminate handler drops what it cached for the old
	// route (proxy, pooled connections).
	table.OnRetired(func(old routetable.Route) {
		tracker.CutRetired(old.SNI, old.Target())
		if forget != nil {
			forget(old)
		}
	})

	// L4 gateway
	gw := proxy.New(table, cfg.ListenAddr, cfg.DialTimeout, cfg.IdleTimeout, cfg.BufferSize, terminator)
	gw.SetTracker(tracker)
	gw.SetConnLimits(cfg.MaxConns, cfg.MaxConnsPerIP)
	if cfg.DirectProxyProtocol {
		log.Printf("ignoring -direct-proxy-protocol: the PROXY header is now sent per route, on the routes whose enclave has confirmed it expects one")
	}
	gw.SetDialer(dialer.DialUpstream)
	if tunnelAcceptor != nil {
		gw.SetTunnelAcceptor(tunnelAcceptor)
	}

	// Start route syncer in background
	go syncer.Run(ctx)

	// Start health/metrics HTTP server
	go func() {
		log.Printf("health/metrics listening on %s", cfg.HealthAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("health server: %v", err)
		}
	}()

	// Graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigCh
		log.Println("shutting down...")
		cancel()

		// Stop health server
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		httpSrv.Shutdown(shutdownCtx)

		// Drain active connections
		gw.Drain()
	}()

	// Run gateway (blocks)
	if err := gw.Run(ctx); err != nil {
		log.Fatalf("gateway: %v", err)
	}

	log.Println("gateway stopped")
}

// splitAndTrim splits a comma-separated list, trimming whitespace and
// dropping empty entries. Used for -cors-origins.
func splitAndTrim(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

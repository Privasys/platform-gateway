// Package config provides configuration loading for the gateway.
package config

import (
	"flag"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"time"
)

// Config holds all gateway configuration.
type Config struct {
	ListenAddr    string        // TCP address to listen on (e.g. ":443")
	HealthAddr    string        // HTTP address for health/metrics (default "127.0.0.1:9090")
	HealthToken   string        // bearer token every health/metrics request must carry; required when HealthAddr is not a loopback address
	ManagementURL string        // Management service URL (e.g. "https://api.developer.privasys.org")
	AuthToken     string        // Bearer token for management service (monitoring+ role)
	PollInterval  time.Duration // How often to sync routes
	DialTimeout   time.Duration // Timeout for connecting to upstream backends
	IdleTimeout   time.Duration // Close idle upstream connections after this duration
	BufferSize    int           // Read buffer size in bytes
	MaxConns      int           // Concurrent client connections in total; 0 disables the cap
	MaxConnsPerIP int           // Concurrent client connections per source IPv4 address or IPv6 /64; 0 disables the cap

	// Terminate-mode (session-relay) options. When TLSCertPath is set,
	// the gateway will terminate inbound TLS for any connection that
	// does NOT advertise the `privasys-ratls/1` ALPN, using the loaded
	// wildcard cert (LE-issued). RA-TLS-aware clients always splice.
	// Empty = terminate mode disabled (gateway is splice-only).
	TLSCertPath         string // path to wildcard cert PEM (e.g. /etc/privasys/tls/wildcard.crt)
	TLSKeyPath          string // path to wildcard cert key PEM
	UpstreamCA          string // optional CA bundle to validate enclave RA-TLS chains; empty enforces only OID policy
	DirectProxyProtocol bool   // ignored: the PROXY v2 header is decided per route (Route.ProxyProtocol)
	CORSOrigins         string // comma-separated list of allowed CORS origins for terminate-mode routes; empty disables CORS
	AppDomains          string // comma-separated domains whose subdomains are tenant apps; wildcard CORS entries never reach across them

	// Adopter hostnames (alias routes). When ACMECacheDir is set, the
	// gateway obtains a Let's Encrypt certificate per published alias over
	// TLS-ALPN-01, gated on the route table. Empty leaves the gateway
	// serving the wildcard only.
	ACMECacheDir  string // directory for issued certificates and the ACME account key
	ACMEEmail     string // ACME account contact address (optional)
	ACMEDirectory string // ACME directory URL; empty = Let's Encrypt production

	// Tunnels accepts enclaves that dial OUT to the gateway (ALPN
	// privasys-tunnel/1) and serves their "tunnel:<enclave_id>" routes over
	// that connection. Requires terminate mode (the tunnel's TLS uses the
	// public certificate).
	Tunnels bool
}

// Load parses configuration from CLI flags with env var fallbacks.
func Load() (*Config, error) {
	cfg := &Config{}

	flag.StringVar(&cfg.ListenAddr, "listen", envOr("GATEWAY_LISTEN", ":443"), "TCP listen address")
	flag.StringVar(&cfg.HealthAddr, "health", envOr("GATEWAY_HEALTH", "127.0.0.1:9090"), "Health/metrics HTTP address. Loopback by default; any other address needs -health-token")
	flag.StringVar(&cfg.HealthToken, "health-token", envOr("GATEWAY_HEALTH_TOKEN", ""), "Bearer token every health/metrics request must carry (required when -health is not a loopback address)")
	flag.StringVar(&cfg.ManagementURL, "management-url", envOr("GATEWAY_MANAGEMENT_URL", ""), "Management service URL")
	flag.StringVar(&cfg.AuthToken, "auth-token", envOr("GATEWAY_AUTH_TOKEN", ""), "Bearer token for management service")
	pollSec := flag.Int("poll-interval", envOrInt("GATEWAY_POLL_INTERVAL", 5), "Route sync poll interval in seconds")
	dialSec := flag.Int("dial-timeout", envOrInt("GATEWAY_DIAL_TIMEOUT", 2), "Upstream dial timeout in seconds")
	idleSec := flag.Int("idle-timeout", envOrInt("GATEWAY_IDLE_TIMEOUT", 300), "Idle connection timeout in seconds")
	flag.IntVar(&cfg.BufferSize, "buffer-size", envOrInt("GATEWAY_BUFFER_SIZE", 32768), "Read buffer size in bytes")
	flag.IntVar(&cfg.MaxConns, "max-conns", envOrInt("GATEWAY_MAX_CONNS", 20000), "Concurrent client connections in total; more are closed on accept (0 disables)")
	flag.IntVar(&cfg.MaxConnsPerIP, "max-conns-per-ip", envOrInt("GATEWAY_MAX_CONNS_PER_IP", 256), "Concurrent client connections per source IPv4 address or IPv6 /64; more are closed on accept (0 disables)")
	flag.StringVar(&cfg.TLSCertPath, "tls-cert", envOr("GATEWAY_TLS_CERT", ""), "Path to public TLS wildcard certificate PEM (enables terminate mode)")
	flag.StringVar(&cfg.TLSKeyPath, "tls-key", envOr("GATEWAY_TLS_KEY", ""), "Path to public TLS wildcard certificate key PEM")
	flag.StringVar(&cfg.UpstreamCA, "upstream-ca", envOr("GATEWAY_UPSTREAM_CA", ""), "CA bundle (PEM) every enclave certificate must chain to. Required in terminate mode.")
	flag.BoolVar(&cfg.DirectProxyProtocol, "direct-proxy-protocol", envOr("GATEWAY_DIRECT_PROXY_PROTOCOL", "") == "true", "Ignored. The PROXY protocol v2 header is sent per route, on direct routes whose enclave confirmed it expects one.")
	flag.StringVar(&cfg.CORSOrigins, "cors-origins", envOr("GATEWAY_CORS_ORIGINS", ""), "Comma-separated list of allowed CORS origins for terminate-mode routes. Supports exact origins (https://chat.privasys.org) and wildcard suffixes (*.privasys.org or https://*.privasys.org). Empty disables CORS.")
	flag.StringVar(&cfg.AppDomains, "app-domains", envOr("GATEWAY_APP_DOMAINS", ""), "Comma-separated domains whose subdomains are tenant apps (e.g. apps.privasys.org). A wildcard CORS origin never matches an app under one; labels \"apps\" and \"apps-*\" are recognised without this.")
	flag.StringVar(&cfg.ACMECacheDir, "acme-cache", envOr("GATEWAY_ACME_CACHE", ""), "Ignored: the gateway no longer obtains certificates for adopter hostnames (they are served in direct mode by their enclave)")
	flag.StringVar(&cfg.ACMEEmail, "acme-email", envOr("GATEWAY_ACME_EMAIL", ""), "Ignored (see -acme-cache)")
	flag.StringVar(&cfg.ACMEDirectory, "acme-directory", envOr("GATEWAY_ACME_DIRECTORY", ""), "Ignored (see -acme-cache)")

	flag.BoolVar(&cfg.Tunnels, "tunnels", envOr("GATEWAY_TUNNELS", "") == "true", "Accept outbound tunnels from enclaves that take no inbound connections (requires -tls-cert)")

	flag.Parse()

	cfg.PollInterval = time.Duration(*pollSec) * time.Second
	cfg.DialTimeout = time.Duration(*dialSec) * time.Second
	cfg.IdleTimeout = time.Duration(*idleSec) * time.Second

	if err := cfg.validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// validate refuses a configuration the gateway must not start with.
func (cfg *Config) validate() error {
	// The health and metrics listener is for this host. Anything on the same
	// network can reach any other address, tenants' workloads included, so
	// such an address needs a token.
	if !loopbackAddr(cfg.HealthAddr) && cfg.HealthToken == "" {
		return fmt.Errorf("health address %q is not a loopback address: set a token (-health-token or GATEWAY_HEALTH_TOKEN) or listen on 127.0.0.1", cfg.HealthAddr)
	}
	if cfg.ManagementURL == "" {
		return fmt.Errorf("management-url is required (set -management-url or GATEWAY_MANAGEMENT_URL)")
	}
	// The routes say where every connection goes, and the request for them
	// carries the gateway's token: both travel over TLS or not at all.
	if u, err := url.Parse(cfg.ManagementURL); err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("management-url must be an https URL, got %q", cfg.ManagementURL)
	}
	if cfg.Tunnels && cfg.TLSCertPath == "" {
		return fmt.Errorf("tunnels require terminate mode (set -tls-cert and -tls-key)")
	}
	if (cfg.TLSCertPath == "") != (cfg.TLSKeyPath == "") {
		return fmt.Errorf("tls-cert and tls-key must both be set or both empty")
	}
	// In terminate mode the gateway reads the traffic and opens its own
	// connection to the enclave. Without a CA to check the enclave's
	// certificate against, it would hand that traffic to whatever answers at
	// the enclave's address.
	if cfg.TLSCertPath != "" && cfg.UpstreamCA == "" {
		return fmt.Errorf("terminate mode requires upstream-ca (set -upstream-ca or GATEWAY_UPSTREAM_CA): the CA every enclave certificate chains to")
	}
	return nil
}

// loopbackAddr reports whether addr (host:port) listens on loopback only: a
// loopback IP or "localhost". An empty host listens on every interface.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envOrInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	var n int
	if _, err := fmt.Sscanf(v, "%d", &n); err == nil {
		return n
	}
	return fallback
}

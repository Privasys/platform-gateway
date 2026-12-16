package config

import (
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	ok := Config{ManagementURL: "https://api.example.org", HealthAddr: "127.0.0.1:9090", TLSCertPath: "c.pem", TLSKeyPath: "k.pem", UpstreamCA: "ca.pem"}
	if err := ok.validate(); err != nil {
		t.Fatalf("a complete terminate-mode configuration was refused: %v", err)
	}
	splice := Config{ManagementURL: "https://api.example.org", HealthAddr: "127.0.0.1:9090"}
	if err := splice.validate(); err != nil {
		t.Fatalf("a splice-only configuration needs no upstream CA: %v", err)
	}

	for name, tc := range map[string]struct {
		change func(*Config)
		want   string
	}{
		"no management URL":         {func(c *Config) { c.ManagementURL = "" }, "management-url is required"},
		"http management URL":       {func(c *Config) { c.ManagementURL = "http://api.example.org" }, "must be an https URL"},
		"http on loopback":          {func(c *Config) { c.ManagementURL = "http://127.0.0.1:8080" }, "must be an https URL"},
		"no scheme":                 {func(c *Config) { c.ManagementURL = "api.example.org" }, "must be an https URL"},
		"https with no host":        {func(c *Config) { c.ManagementURL = "https://" }, "must be an https URL"},
		"upper-case scheme is http": {func(c *Config) { c.ManagementURL = "HTTP://api.example.org" }, "must be an https URL"},
		"terminate without a CA":    {func(c *Config) { c.UpstreamCA = "" }, "terminate mode requires upstream-ca"},
		"certificate without key":   {func(c *Config) { c.TLSKeyPath = "" }, "both be set or both empty"},
		"tunnels without terminate": {func(c *Config) { c.TLSCertPath, c.TLSKeyPath, c.UpstreamCA, c.Tunnels = "", "", "", true }, "tunnels require terminate mode"},
		"health on every interface": {func(c *Config) { c.HealthAddr = ":9090" }, "not a loopback address"},
		"health on 0.0.0.0":         {func(c *Config) { c.HealthAddr = "0.0.0.0:9090" }, "not a loopback address"},
		"health on a private IP":    {func(c *Config) { c.HealthAddr = "10.0.0.5:9090" }, "not a loopback address"},
		"health on a name":          {func(c *Config) { c.HealthAddr = "gateway.internal:9090" }, "not a loopback address"},
		"health with no port":       {func(c *Config) { c.HealthAddr = "127.0.0.1" }, "not a loopback address"},
	} {
		c := ok
		tc.change(&c)
		if err := c.validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want one containing %q", name, err, tc.want)
		}
	}
}

// TestHealthAddress checks which health addresses start without a token: the
// loopback ones only. Any other starts with a token.
func TestHealthAddress(t *testing.T) {
	base := Config{ManagementURL: "https://api.example.org"}
	for _, addr := range []string{"127.0.0.1:9090", "[::1]:9090", "localhost:9090", "127.0.0.2:9090"} {
		c := base
		c.HealthAddr = addr
		if err := c.validate(); err != nil {
			t.Errorf("%s refused without a token: %v", addr, err)
		}
	}
	for _, addr := range []string{":9090", "0.0.0.0:9090", "[::]:9090", "10.0.0.5:9090"} {
		c := base
		c.HealthAddr, c.HealthToken = addr, "t"
		if err := c.validate(); err != nil {
			t.Errorf("%s with a token refused: %v", addr, err)
		}
	}
}

package config

import (
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	ok := Config{ManagementURL: "https://api.example.org", TLSCertPath: "c.pem", TLSKeyPath: "k.pem", UpstreamCA: "ca.pem"}
	if err := ok.validate(); err != nil {
		t.Fatalf("a complete terminate-mode configuration was refused: %v", err)
	}
	splice := Config{ManagementURL: "https://api.example.org"}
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
	} {
		c := ok
		tc.change(&c)
		if err := c.validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want one containing %q", name, err, tc.want)
		}
	}
}

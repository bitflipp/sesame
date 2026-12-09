package main

import (
	"strings"
	"testing"
)

func TestConfigHardeningValidation(t *testing.T) {
	base := func() *Config {
		return &Config{
			ExternalURL: "https://auth.example.com", Secret: testSecret,
			Session: SessionConfig{CookieDomain: "example.com"},
			SMTP:    SMTPConfig{Host: "h", From: "a@example.com"},
			Users:   []User{{Email: "a@example.com"}},
			Access:  []AccessRule{{Domain: "app.example.com", Subject: []string{"*"}}},
		}
	}
	bad := map[string]func(*Config){
		"duplicate user": func(c *Config) { c.Users = append(c.Users, User{Email: "A@example.com"}) },
		"wildcard tld":   func(c *Config) { c.Access[0].Domain = "*.com" },
		"wildcard dot":   func(c *Config) { c.Access[0].Domain = "*." },
		"low-entropy":    func(c *Config) { c.Secret = strings.Repeat("ab", 20) },
		"repeated char":  func(c *Config) { c.Secret = strings.Repeat("k", 40) },
	}
	for name, mut := range bad {
		c := base()
		mut(c)
		if c.validate() == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	good := map[string]func(*Config){
		"registrable wildcard": func(c *Config) { c.Access[0].Domain = "*.example.com" },
		"intranet wildcard": func(c *Config) {
			c.ExternalURL, c.Session.CookieDomain = "https://portal", "portal"
			c.Access[0].Domain = "*.portal"
		},
	}
	for name, mut := range good {
		c := base()
		mut(c)
		if err := c.validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

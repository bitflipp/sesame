package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRequireUserVerification(t *testing.T) {
	cfg := passkeyConfig(t)
	cfg.Passkey.RequireUserVerification = true
	s, err := NewServer(cfg, &fakeSender{codes: make(chan string, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	type loginOpts struct {
		PublicKey struct {
			UserVerification string `json:"userVerification"`
		} `json:"publicKey"`
	}
	var login loginOpts
	decode(t, postJSON(s, "/passkeys/login/begin", nil), &login)
	if login.PublicKey.UserVerification != "required" {
		t.Errorf("login userVerification = %q", login.PublicKey.UserVerification)
	}

	var reg struct {
		PublicKey struct {
			AuthenticatorSelection struct {
				UserVerification string `json:"userVerification"`
			} `json:"authenticatorSelection"`
		} `json:"publicKey"`
	}
	decode(t, postJSON(s, "/passkeys/register/begin", nil, sessionCookie(s, "alice@example.com")), &reg)
	if got := reg.PublicKey.AuthenticatorSelection.UserVerification; got != "required" {
		t.Errorf("registration userVerification = %q", got)
	}

	// The default stays "preferred".
	s2, _ := newPasskeyServer(t)
	login = loginOpts{}
	decode(t, postJSON(s2, "/passkeys/login/begin", nil), &login)
	if login.PublicKey.UserVerification == "required" {
		t.Error("user verification required by default")
	}
}

func TestNewConfigKeysFromTOML(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.toml")
	body := `
external_url = "https://auth.example.com"
secret = "` + testSecret + `"
[session]
cookie_domain = "example.com"
[smtp]
host = "localhost"
from = "a@example.com"
[passkey]
store = "` + filepath.Join(t.TempDir(), "p.db") + `"
register_max_age = "2m"
require_user_verification = true
[[users]]
email = "a@example.com"
sessions_valid_after = 2026-01-02T03:04:05Z
[[access]]
domain = "app.example.com"
subject = ["*"]
`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := c.Lookup("a@example.com")
	if want := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC); !u.SessionsValidAfter.Equal(want) {
		t.Errorf("sessions_valid_after = %v", u.SessionsValidAfter)
	}
	if c.Passkey.RegisterMaxAge != 2*time.Minute || !c.Passkey.RequireUserVerification {
		t.Errorf("passkey options = %+v", c.Passkey)
	}
}

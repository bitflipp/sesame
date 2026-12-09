package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPasskeyRegistrationNeedsFreshSignIn(t *testing.T) {
	s, _ := newPasskeyServer(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	max := s.cfg.Passkey.RegisterMaxAge
	if max != 5*time.Minute {
		t.Fatalf("default register_max_age = %v", max)
	}

	reason := func(w *httptest.ResponseRecorder) string {
		var v struct {
			Error string `json:"error"`
		}
		json.Unmarshal(w.Body.Bytes(), &v)
		return v.Error
	}
	for _, tc := range []struct {
		name   string
		issued int64
		fresh  bool
	}{
		{"just signed in", now.Unix(), true},
		{"edge of window", now.Add(-max + time.Second).Unix(), true},
		{"expired window", now.Add(-max - time.Second).Unix(), false},
		{"hours old", now.Add(-3 * time.Hour).Unix(), false},
		{"cookie without the claim", 0, false},
		{"issued in the future", now.Add(time.Hour).Unix(), false},
	} {
		c := signedSession(s, "alice@example.com", tc.issued)
		for _, target := range []string{"/passkeys/register/begin", "/passkeys/register/finish"} {
			w := postJSON(s, target, nil, c)
			if tc.fresh && reason(w) == "reauth_required" {
				t.Errorf("%s %s: fresh session refused", tc.name, target)
			}
			if !tc.fresh && (w.Code != http.StatusUnauthorized || reason(w) != "reauth_required") {
				t.Errorf("%s %s: got %d %s, want reauth_required", tc.name, target, w.Code, w.Body)
			}
		}
	}
	// A stale session is still a session: it keeps working for ordinary pages.
	w := do(s, "GET", "/", nil, signedSession(s, "alice@example.com", now.Add(-3*time.Hour).Unix()))
	if !strings.Contains(w.Body.String(), "alice@example.com") {
		t.Error("stale session no longer works for ordinary pages")
	}
}

func TestLoginReauthShowsFormToSignedInUser(t *testing.T) {
	s, _ := newTestServer(t)
	sess := sessionCookie(s, "alice@example.com")
	if w := do(s, "GET", "/login", nil, sess); w.Code != http.StatusFound {
		t.Errorf("signed-in /login: %d, want redirect", w.Code)
	}
	w := do(s, "GET", "/login?reauth=1&rd=https%3A%2F%2Fauth.example.com%2F", nil, sess)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="email"`) {
		t.Errorf("reauth form: %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `value="https://auth.example.com/"`) {
		t.Error("reauth form dropped rd")
	}
	// The open-redirect rules still apply.
	w = do(s, "GET", "/login?reauth=1&rd=https%3A%2F%2Fevil.test%2F", nil, sess)
	if !strings.Contains(w.Body.String(), `name="rd" value=""`) {
		t.Error("reauth reflected an unsafe rd")
	}
}

func TestRegisterMaxAgeValidation(t *testing.T) {
	c := passkeyConfig(t)
	c.Passkey.RegisterMaxAge = -time.Second
	if c.validate() == nil {
		t.Error("negative register_max_age accepted")
	}
}

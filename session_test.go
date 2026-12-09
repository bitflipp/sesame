package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// signedSession is a validly signed session cookie minted at the given sign-in time.
func signedSession(s *Server, email string, issued int64) *http.Cookie {
	c := sessionCookie(s, email)
	c.Value = s.sign(claims{Kind: kindSession, Email: email, Issued: issued, Expires: s.now().Add(time.Hour).Unix()})
	return c
}

func TestSessionsCarryIssuedTime(t *testing.T) {
	s, f := newTestServer(t)
	w := do(s, "POST", "/login", url.Values{"email": {"alice@example.com"}})
	pending := cookieByName(w, s.pendingCookieName())
	var code string
	select {
	case m := <-f.codes:
		code = strings.Fields(m)[1]
	case <-time.After(time.Second):
		t.Fatal("no code sent")
	}
	w = do(s, "POST", "/token", url.Values{"token": {code}}, pending)
	sess := cookieByName(w, "sesame")
	if sess == nil {
		t.Fatalf("no session: %d", w.Code)
	}
	c, err := s.parse(sess.Value, kindSession)
	if err != nil || c.Issued == 0 || time.Since(time.Unix(c.Issued, 0)) > time.Minute {
		t.Errorf("session Issued = %d, err %v", c.Issued, err)
	}
}

func TestSessionsValidAfter(t *testing.T) {
	cfg := testConfig(t)
	s, err := NewServer(cfg, &fakeSender{codes: make(chan string, 1)})
	if err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().Add(-time.Hour)
	u := cfg.users["alice@example.com"]
	u.SessionsValidAfter = cutoff
	cfg.users["alice@example.com"] = u

	verify := func(c *http.Cookie) int {
		r := httptest.NewRequest("GET", "/verify", nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.AddCookie(c)
		r.Header.Set("X-Forwarded-Host", "open.example.com")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code
	}
	if code := verify(signedSession(s, "alice@example.com", cutoff.Add(-time.Minute).Unix())); code != http.StatusFound {
		t.Errorf("session from before the cutoff: %d, want redirect to login", code)
	}
	if code := verify(signedSession(s, "alice@example.com", 0)); code != http.StatusFound {
		t.Errorf("session without Issued: %d, want redirect to login", code)
	}
	if code := verify(signedSession(s, "alice@example.com", cutoff.Add(time.Minute).Unix())); code != http.StatusOK {
		t.Errorf("session after the cutoff: %d", code)
	}
	// Other users are unaffected.
	if code := verify(signedSession(s, "bob@corp.test", 0)); code != http.StatusOK {
		t.Errorf("unrelated user revoked: %d", code)
	}
}

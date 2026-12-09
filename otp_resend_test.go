package main

import (
	"testing"
	"time"
)

func TestOTPResendKeepsPendingCode(t *testing.T) {
	now := time.Now()
	s := NewOTPStore(TokenConfig{Length: 8, TTL: time.Minute, MaxAttempts: 3, RateLimitPerHour: 10})
	s.now = func() time.Time { return now }

	first, _ := s.Issue("a@x", "1.1.1.1")
	s.Verify("a@x", "x")
	s.Verify("a@x", "x")
	// A stranger requesting a code for the same address must not replace the
	// pending one or reset the guess counter.
	now = now.Add(30 * time.Second)
	second, err := s.Issue("a@x", "2.2.2.2")
	if err != nil || second != first {
		t.Fatalf("pending code replaced: %q -> %q (%v)", first, second, err)
	}
	if n := len(s.issued["e:a@x"]); n != 1 {
		t.Errorf("resend charged the email bucket: %d", n)
	}
	if n := len(s.issued["i:2.2.2.2"]); n != 1 {
		t.Errorf("resend did not charge the IP bucket: %d", n)
	}
	if s.Verify("a@x", "x") || s.Verify("a@x", first) {
		t.Error("attempt counter was reset by a re-request")
	}

	// A resend extends the lifetime so the email's "expires in N minutes" holds.
	s.Issue("b@x", "1.1.1.1")
	now = now.Add(50 * time.Second)
	s.Issue("b@x", "1.1.1.1")
	now = now.Add(50 * time.Second)
	if e, ok := s.entries["b@x"]; !ok || e.expires.Before(now) {
		t.Error("resend did not extend the lifetime")
	}
	// After expiry a request mints a new code.
	now = now.Add(2 * time.Minute)
	if c, _ := s.Issue("b@x", "1.1.1.1"); !s.Verify("b@x", c) {
		t.Error("fresh code after expiry rejected")
	}
}

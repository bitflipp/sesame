package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRateKeyBucketsIPv6By64(t *testing.T) {
	s, _ := newTestServer(t)
	for _, tc := range []struct{ remote, want string }{
		{"203.0.113.9:1", "203.0.113.9"},
		{"[::ffff:203.0.113.9]:1", "203.0.113.9"},
		{"[2001:db8:1:2:aaaa::1]:1", "2001:db8:1:2::/64"},
		{"[2001:db8:1:2:bbbb:cccc:dddd:eeee]:1", "2001:db8:1:2::/64"},
		{"[2001:db8:1:3::1]:1", "2001:db8:1:3::/64"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.remote
		if got := s.rateKey(r); got != tc.want {
			t.Errorf("rateKey(%s) = %q, want %q", tc.remote, got, tc.want)
		}
	}
}

func TestPasskeyBeginLimitSharedAcrossIPv6Prefix(t *testing.T) {
	s, _ := newPasskeyServer(t)
	begin := func(remote string) int {
		r := httptest.NewRequest("POST", "/passkeys/login/begin", nil)
		r.Header.Set("Origin", testOrigin)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < passkeyBeginLimit; i++ {
		// A different address in the same /64 each time.
		if code := begin(fmt.Sprintf("[2001:db8:5:5::%x]:1", i+1)); code != http.StatusOK {
			t.Fatalf("begin %d: %d", i, code)
		}
	}
	if code := begin("[2001:db8:5:5:ffff::9]:1"); code != http.StatusTooManyRequests {
		t.Errorf("another address in the same /64 was not limited: %d", code)
	}
	if code := begin("[2001:db8:5:6::1]:1"); code != http.StatusOK {
		t.Errorf("a neighbouring /64 was limited: %d", code)
	}
}

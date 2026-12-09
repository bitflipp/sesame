package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// endless yields bytes forever and counts how many were consumed.
type endless struct{ n int }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	e.n += len(p)
	return len(p), nil
}

func TestPasskeyFinishBodyIsBounded(t *testing.T) {
	s, _ := newPasskeyServer(t)
	sess := sessionCookie(s, "alice@example.com")

	for _, tc := range []struct {
		finish, begin string
		cookies       []*http.Cookie
	}{
		{"/passkeys/login/finish", "/passkeys/login/begin", nil},
		{"/passkeys/register/finish", "/passkeys/register/begin", []*http.Cookie{sess}},
	} {
		w := postJSON(s, tc.begin, nil, tc.cookies...)
		cookies := append(tc.cookies, cookieByName(w, s.ceremonyCookieName()))
		body := &endless{}
		r := httptest.NewRequest("POST", tc.finish, body)
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w = httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code == http.StatusOK {
			t.Errorf("%s: oversized body accepted: %s", tc.finish, w.Body)
		}
		if body.n > 4*maxPasskeyBody {
			t.Errorf("%s consumed %d bytes of an endless body", tc.finish, body.n)
		}
	}
}

func TestPasskeyStoreRefusesCredentialTakeover(t *testing.T) {
	s, _ := newPasskeyServer(t)
	id := []byte("credential-id-1")
	mk := func(email, name string) Passkey {
		return Passkey{ID: id, Email: email, Name: name, CreatedAt: time.Now(), Credential: webauthn.Credential{ID: id}}
	}
	if err := s.passkeys.Put(mk("alice@example.com", "alice's")); err != nil {
		t.Fatal(err)
	}
	if err := s.passkeys.Put(mk("mallory@example.com", "mallory's")); err != errPasskeyConflict {
		t.Fatalf("takeover not refused: %v", err)
	}
	got, err := s.passkeys.Get(id)
	if err != nil || got.Email != "alice@example.com" || got.Name != "alice's" {
		t.Errorf("record changed after refused Put: %+v, %v", got, err)
	}
	// The owner may rewrite their own record.
	if err := s.passkeys.Put(mk("alice@example.com", "renamed")); err != nil {
		t.Errorf("owner rewrite refused: %v", err)
	}
}

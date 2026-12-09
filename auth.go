package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	kindSession = "s"
	kindPending = "p"
)

// claims is the signed cookie payload. Session cookies only carry the email;
// name and groups are looked up from the config on every request so config
// changes (including removals) take effect immediately.
type claims struct {
	Kind    string `json:"k"`
	Email   string `json:"e"`
	Expires int64  `json:"x"`
	// Issued is when the user last authenticated (code or passkey). It drives
	// per-user revocation (sessions_valid_after) and the fresh-login
	// requirement for registering passkeys. Cookies minted before it existed
	// carry 0, which counts as "not recently authenticated".
	Issued int64 `json:"i,omitempty"`
}

type Server struct {
	cfg    *Config
	otp    *OTPStore
	sender Sender
	mux    *http.ServeMux
	now    func() time.Time

	// These are non-nil only when [passkey] store is configured.
	passkeys *PasskeyStore
	webauthn *webauthn.WebAuthn
	ceremony *ceremonyStore

	// passkeyBegins bounds the unauthenticated login-begin endpoint per IP.
	passkeyBegins *fixedWindowLimiter

	// submits bounds the login/token form submissions per IP: those handlers
	// buffer the request body and log, so unbounded posts would cost memory
	// and log space.
	submits *fixedWindowLimiter

	// warnUntrustedXFF rate-limits the "X-Forwarded-For ignored" warning to one
	// line per process.
	warnUntrustedXFF sync.Once
	// warnUntrustedForward does the same for forwarded /verify headers.
	warnUntrustedForward sync.Once
}

func NewServer(cfg *Config, sender Sender) (*Server, error) {
	s := &Server{
		cfg: cfg, otp: NewOTPStore(cfg.Token), sender: sender, now: time.Now,
		ceremony:      newCeremonyStore(passkeyCeremonyTTL),
		passkeyBegins: newFixedWindowLimiter(passkeyBeginLimit, passkeyBeginWindow),
		submits:       newFixedWindowLimiter(submitLimit, submitWindow),
	}
	if cfg.PasskeysEnabled() {
		// One relying party covers the portal origin. The RP ID defaults to the
		// cookie domain so a passkey registered here stays usable across the
		// portal's subdomains; config validation guarantees the origin is that
		// domain or a child of it, which WebAuthn requires.
		w, err := webauthn.New(&webauthn.Config{
			RPID:          cfg.Passkey.RPID,
			RPDisplayName: cfg.Passkey.RPName,
			RPOrigins:     []string{cfg.external.Scheme + "://" + cfg.external.Host},
			AuthenticatorSelection: protocol.AuthenticatorSelection{
				// Discoverable credentials are what make usernameless sign-in
				// possible; user verification is preferred rather than required
				// so a security key without a PIN still works.
				ResidentKey:      protocol.ResidentKeyRequirementRequired,
				UserVerification: protocol.VerificationPreferred,
			},
		})
		if err != nil {
			return nil, err
		}
		store, err := OpenPasskeyStore(cfg.Passkey.Store)
		if err != nil {
			return nil, err
		}
		s.webauthn, s.passkeys = w, store
	}
	s.mux = http.NewServeMux()
	s.mux.HandleFunc("/verify", s.handleVerify)
	s.mux.HandleFunc("GET /login", s.handleLoginForm)
	s.mux.HandleFunc("POST /login", s.handleLoginSubmit)
	s.mux.HandleFunc("GET /token", s.handleTokenForm)
	s.mux.HandleFunc("POST /token", s.handleTokenSubmit)
	s.mux.HandleFunc("GET /{$}", s.handleIndex)
	s.mux.HandleFunc("GET /lang", s.handleLang)
	s.mux.HandleFunc("POST /logout", s.handleLogout)
	s.mux.HandleFunc("GET /icon.svg", serveIcon("icon.svg", "image/svg+xml"))
	s.mux.HandleFunc("GET /apple-touch-icon.png", serveIcon("apple-touch-icon.png", "image/png"))
	s.mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	if s.webauthn != nil {
		s.mux.HandleFunc("POST /passkeys/register/begin", s.handlePasskeyRegisterBegin)
		s.mux.HandleFunc("POST /passkeys/register/finish", s.handlePasskeyRegisterFinish)
		s.mux.HandleFunc("POST /passkeys/login/begin", s.handlePasskeyLoginBegin)
		s.mux.HandleFunc("POST /passkeys/login/finish", s.handlePasskeyLoginFinish)
		s.mux.HandleFunc("POST /passkeys/delete", s.handlePasskeyDelete)
		s.mux.HandleFunc("GET /passkeys.js", servePasskeyJS)
	}
	return s, nil
}

// Close releases the passkey database, if one is open.
func (s *Server) Close() error {
	if s.passkeys != nil {
		return s.passkeys.Close()
	}
	return nil
}

//go:embed icon.svg apple-touch-icon.png
var iconFS embed.FS

func serveIcon(name, contentType string) http.HandlerFunc {
	data, err := iconFS.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(data)
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "same-origin")
	// No form-action: browsers apply it to redirects after a form POST, which
	// would block the redirect back to the protected app. script-src and
	// connect-src are limited to our own origin for the passkey page script.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Frame-Options", "DENY") // legacy twin of frame-ancestors
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
	if s.cfg.secureCookie {
		// No includeSubDomains: the apps on sibling hosts may not all be https.
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
	s.mux.ServeHTTP(&errorWriter{ResponseWriter: w, s: s, r: r}, r)
}

func (s *Server) sign(c claims) string {
	p, _ := json.Marshal(c)
	body := base64.RawURLEncoding.EncodeToString(p)
	return body + "." + base64.RawURLEncoding.EncodeToString(s.mac(body))
}

func (s *Server) mac(body string) []byte {
	h := hmac.New(sha256.New, s.cfg.secretBytes)
	h.Write([]byte(body))
	return h.Sum(nil)
}

func (s *Server) parse(value, kind string) (claims, error) {
	var c claims
	body, sig, ok := strings.Cut(value, ".")
	if !ok {
		return c, errors.New("malformed cookie")
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, s.mac(body)) {
		return c, errors.New("bad signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || json.Unmarshal(raw, &c) != nil {
		return c, errors.New("malformed payload")
	}
	if c.Kind != kind || s.now().Unix() >= c.Expires {
		return c, errors.New("wrong kind or expired")
	}
	return c, nil
}

func (s *Server) pendingCookieName() string { return s.cfg.Session.CookieName + "_pending" }

func (s *Server) setCookie(w http.ResponseWriter, name, value, domain, sameSite string, maxAge int) {
	c := &http.Cookie{
		Name: name, Value: value, Path: "/", Domain: domain, MaxAge: maxAge,
		HttpOnly: true, Secure: s.cfg.secureCookie, SameSite: http.SameSiteLaxMode,
	}
	if sameSite == "strict" {
		c.SameSite = http.SameSiteStrictMode
	}
	http.SetCookie(w, c)
}

func (s *Server) setSession(w http.ResponseWriter, email string) {
	life := s.cfg.Session.Lifetime
	v := s.sign(claims{Kind: kindSession, Email: email, Issued: s.now().Unix(), Expires: s.now().Add(life).Unix()})
	s.setCookie(w, s.cfg.Session.CookieName, v, s.cfg.Session.CookieDomain, "lax", int(life.Seconds()))
}

func (s *Server) setPending(w http.ResponseWriter, email string) {
	ttl := s.cfg.Token.TTL
	v := s.sign(claims{Kind: kindPending, Email: email, Expires: s.now().Add(ttl).Unix()})
	s.setCookie(w, s.pendingCookieName(), v, "", "strict", int(ttl.Seconds()))
}

// session returns the signed-in user, if the request carries a valid session
// for an address that is still allowed.
func (s *Server) session(r *http.Request) (User, bool) {
	u, _, ok := s.sessionClaims(r)
	return u, ok
}

// sessionClaims is session plus the verified cookie claims. A session minted
// before the user's sessions_valid_after cutoff is rejected, which is how an
// operator revokes the sessions of one user without rotating the secret.
func (s *Server) sessionClaims(r *http.Request) (User, claims, bool) {
	ck, err := r.Cookie(s.cfg.Session.CookieName)
	if err != nil {
		return User{}, claims{}, false
	}
	c, err := s.parse(ck.Value, kindSession)
	if err != nil {
		return User{}, claims{}, false
	}
	u, ok := s.cfg.Lookup(c.Email)
	if !ok || (!u.SessionsValidAfter.IsZero() && c.Issued < u.SessionsValidAfter.Unix()) {
		return User{}, claims{}, false
	}
	return u, c, true
}

// handleVerify implements Caddy's forward_auth contract: 2xx with identity
// headers when signed in, otherwise a redirect to the login portal. The
// forwarded Host/Proto/Uri headers decide authorization and the return
// redirect, so they are honored only when the peer is a trusted proxy — the
// same policy as X-Forwarded-For in clientIP. Without them no host matches an
// access rule, so a direct (unproxied) caller is denied rather than tricked.
func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	host := r.Header.Get("X-Forwarded-Host")
	proto := firstNonEmpty(r.Header.Get("X-Forwarded-Proto"), "https")
	uri := firstNonEmpty(r.Header.Get("X-Forwarded-Uri"), "/")
	if !s.trustedPeer(r) {
		if host != "" || r.Header.Get("X-Forwarded-Proto") != "" || r.Header.Get("X-Forwarded-Uri") != "" {
			s.warnUntrustedForward.Do(func() {
				s.logf("ignoring X-Forwarded-Host/Proto/Uri from untrusted peer %s: add the proxy to trusted_proxies", r.RemoteAddr)
			})
		}
		host, proto, uri = "", "https", "/"
	}
	if u, ok := s.session(r); ok {
		if !s.cfg.Authorize(u, host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		name := u.Name
		if name == "" {
			name = u.Email
		}
		h := w.Header()
		h.Set("Remote-User", u.Email)
		h.Set("Remote-Email", u.Email)
		h.Set("Remote-Name", name)
		h.Set("Remote-Groups", strings.Join(u.Groups, ","))
		for k, v := range s.cfg.ExtraHeaders(u, host) {
			h[k] = v
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	target := s.cfg.external.JoinPath("login")
	if host != "" {
		q := target.Query()
		q.Set("rd", proto+"://"+host+uri)
		target.RawQuery = q.Encode()
	}
	http.Redirect(w, r, target.String(), http.StatusFound)
}

// safeLocalPath returns rd when it is a local path that a browser cannot turn
// into a protocol-relative ("//host") URL, and "" otherwise. ASCII controls are
// rejected rather than stripped: browsers remove tab, CR and LF before parsing
// a URL, so "/\t/evil.test" would otherwise be read as "//evil.test".
func safeLocalPath(rd string) string {
	if rd == "" || rd[0] != '/' || strings.HasPrefix(rd, "//") || strings.Contains(rd, `\`) {
		return ""
	}
	for i := 0; i < len(rd); i++ {
		if rd[i] < 0x20 || rd[i] == 0x7f {
			return ""
		}
	}
	return rd
}

// safeRedirect returns rd if it points at the portal itself or at a host with a
// configured access rule, and "" otherwise (prevents open redirects). Tying the
// allowed targets to the configured hosts means a too-broad cookie domain can
// never widen the redirect surface.
func (s *Server) safeRedirect(rd string) string {
	u, err := url.Parse(rd)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return ""
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if h == "" {
		return ""
	}
	if h == strings.ToLower(s.cfg.external.Hostname()) {
		return u.String()
	}
	for _, r := range s.cfg.Access {
		if domainMatches(r.Domain, h) {
			return u.String()
		}
	}
	return ""
}

// recentlyAuthenticated reports whether the session cookie was minted by a
// sign-in within passkey.register_max_age. Registering a passkey creates a
// credential that outlives the cookie, so a replayed or leaked cookie alone
// must not be enough.
func (s *Server) recentlyAuthenticated(c claims) bool {
	age := s.now().Sub(time.Unix(c.Issued, 0))
	return c.Issued > 0 && age >= 0 && age <= s.cfg.Passkey.RegisterMaxAge
}

// rateKey is the per-client key for rate limits: the client IP, with IPv6
// addresses collapsed to their /64 so one subscriber cannot mint unlimited
// "distinct" clients from a delegated prefix.
func (s *Server) rateKey(r *http.Request) string {
	ip := s.clientIP(r)
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Is4() {
		return ip
	}
	p, err := addr.Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

// peerAddr parses the request's peer address. The returned string is the raw
// host when it is not an IP address; the Addr is invalid in that case.
func peerAddr(r *http.Request) (netip.Addr, string) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, host
	}
	return addr.Unmap(), host
}

// trustedPeer reports whether the connection's peer is a configured proxy,
// which is what makes the forwarded headers believable.
func (s *Server) trustedPeer(r *http.Request) bool {
	addr, _ := peerAddr(r)
	if !addr.IsValid() {
		return false
	}
	for _, p := range s.cfg.trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// clientIP returns the peer address, or X-Forwarded-For's last hop when the
// peer is a trusted proxy. X-Forwarded-For from an untrusted peer is ignored;
// the first time that happens it is logged, because it usually means the proxy
// is missing from trusted_proxies and every client shares one rate-limit bucket.
func (s *Server) clientIP(r *http.Request) string {
	addr, host := peerAddr(r)
	if !addr.IsValid() {
		return host
	}
	xff := r.Header.Get("X-Forwarded-For")
	if !s.trustedPeer(r) {
		if xff != "" {
			s.warnUntrustedXFF.Do(func() {
				s.logf("ignoring X-Forwarded-For %q from untrusted peer %s: add the proxy to trusted_proxies, otherwise all clients share one rate-limit bucket", xff, addr)
			})
		}
		return addr.String()
	}
	if xff != "" {
		parts := strings.Split(xff, ",")
		if ip, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
			return ip.String()
		}
	}
	return addr.String()
}

// Run starts the periodic sweep of expired tokens and passkey ceremonies.
func (s *Server) Run(stop <-chan struct{}) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.otp.Sweep()
			s.ceremony.sweep()
			s.passkeyBegins.sweep()
			s.submits.sweep()
		case <-stop:
			return
		}
	}
}

func (s *Server) logf(format string, args ...any) { log.Printf(format, args...) }

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

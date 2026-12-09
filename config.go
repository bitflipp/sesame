package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

type Config struct {
	Listen          string   `toml:"listen"`
	ExternalURL     string   `toml:"external_url"`
	Secret          string   `toml:"secret"`
	SecretFile      string   `toml:"secret_file"`
	TrustedProxies  []string `toml:"trusted_proxies"`
	DefaultLanguage string   `toml:"default_language"`

	Session SessionConfig `toml:"session"`
	Token   TokenConfig   `toml:"token"`
	SMTP    SMTPConfig    `toml:"smtp"`
	Passkey PasskeyConfig `toml:"passkey"`
	Access  []AccessRule  `toml:"access"`
	Users   []User        `toml:"users"`

	// derived by validate
	external     *url.URL
	trusted      []netip.Prefix
	secretBytes  []byte
	users        map[string]User
	secureCookie bool
}

type SessionConfig struct {
	CookieName   string        `toml:"cookie_name"`
	CookieDomain string        `toml:"cookie_domain"`
	Lifetime     time.Duration `toml:"lifetime"`
}

type TokenConfig struct {
	Length           int           `toml:"length"`
	TTL              time.Duration `toml:"ttl"`
	MaxAttempts      int           `toml:"max_attempts"`
	RateLimitPerHour int           `toml:"rate_limit_per_hour"`
}

type SMTPConfig struct {
	Host     string `toml:"host"`
	Port     int    `toml:"port"`
	TLS      string `toml:"tls"` // starttls | tls | none
	Username string `toml:"username"`
	Password string `toml:"password"`
	From     string `toml:"from"`
}

// PasskeyConfig enables WebAuthn passkeys. An empty Store disables the whole
// feature, so configurations written before passkeys existed keep working
// unchanged. RPID is the WebAuthn Relying Party ID (a registrable domain); it
// defaults to session.cookie_domain so one passkey covers every subdomain, and
// RPName is the human-readable name shown by authenticators.
type PasskeyConfig struct {
	Store  string `toml:"store"`
	RPID   string `toml:"rp_id"`
	RPName string `toml:"rp_name"`

	// RegisterMaxAge is how recently the user must have signed in (by code or
	// passkey) to add a passkey; default 5m. RequireUserVerification demands a
	// PIN or biometric for every passkey ceremony; off by default so PIN-less
	// security keys keep working.
	RegisterMaxAge          time.Duration `toml:"register_max_age"`
	RequireUserVerification bool          `toml:"require_user_verification"`
}

// AccessRule grants the listed subjects access to a protected host. Domain is
// an exact host or a "*.example.com" wildcard. Subjects are "user:<email>",
// "group:<name>" or "*" (any signed-in user). Hosts matched by no rule are denied.
//
// Headers optionally adds response headers to /verify for hosts the rule
// grants. Values may use {email}, {user} (the part before the @), {name}
// (falling back to the email) and {groups} (comma-separated).
type AccessRule struct {
	Domain  string            `toml:"domain"`
	Subject []string          `toml:"subject"`
	Headers map[string]string `toml:"headers"`
}

type User struct {
	Email  string   `toml:"email"`
	Name   string   `toml:"name"`
	Groups []string `toml:"groups"`

	// SessionsValidAfter, when set, rejects this user's sessions issued
	// before that instant (an RFC 3339 timestamp) so they must sign in again.
	SessionsValidAfter time.Time `toml:"sessions_valid_after"`
}

// placeholderSecret is the value shipped in sesame.example.toml. Copying it
// would make every session cookie forgeable, so validate rejects it outright.
const placeholderSecret = "change-me-to-at-least-32-random-bytes!"

func LoadConfig(path string) (*Config, error) {
	var c Config
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		return nil, err
	}
	if u := md.Undecoded(); len(u) > 0 {
		return nil, fmt.Errorf("unknown config keys: %v", u)
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	return &c, nil
}

func (c *Config) validate() error {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:9091"
	}
	u, err := url.Parse(c.ExternalURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("external_url must be an absolute http(s) URL")
	}
	c.external = u
	c.secureCookie = u.Scheme == "https"

	secret := c.Secret
	if c.SecretFile != "" {
		if secret != "" {
			return errors.New("set only one of secret and secret_file")
		}
		b, err := os.ReadFile(c.SecretFile)
		if err != nil {
			return err
		}
		secret = strings.TrimSpace(string(b))
	}
	if len(secret) < 32 {
		return errors.New("secret must be at least 32 bytes")
	}
	if secret == placeholderSecret {
		return errors.New("secret is the example placeholder from sesame.example.toml; generate a random one")
	}
	if weakSecret([]byte(secret)) {
		return errors.New("secret has fewer than 8 distinct bytes; use 32+ bytes of random data")
	}
	c.secretBytes = []byte(secret)

	if c.DefaultLanguage == "" {
		c.DefaultLanguage = fallbackLang
	}
	if _, ok := catalogs[c.DefaultLanguage]; !ok {
		return fmt.Errorf("default_language: unsupported language %q", c.DefaultLanguage)
	}

	if len(c.TrustedProxies) == 0 {
		c.TrustedProxies = []string{"127.0.0.0/8", "::1/128"}
	}
	for _, p := range c.TrustedProxies {
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			addr, aerr := netip.ParseAddr(p)
			if aerr != nil {
				return fmt.Errorf("trusted_proxies: %q is not an IP or CIDR", p)
			}
			pfx = netip.PrefixFrom(addr, addr.BitLen())
		}
		c.trusted = append(c.trusted, pfx)
	}

	s := &c.Session
	if s.CookieName == "" {
		s.CookieName = "sesame"
	}
	s.CookieDomain = strings.ToLower(strings.TrimPrefix(s.CookieDomain, "."))
	if s.CookieDomain == "" {
		return errors.New("session.cookie_domain is required (the parent domain shared by the portal and your apps)")
	}
	host := strings.ToLower(c.external.Hostname())
	if host != s.CookieDomain && !strings.HasSuffix(host, "."+s.CookieDomain) {
		return errors.New("session.cookie_domain must be the host of external_url or a parent of it")
	}
	// A single-label parent of the portal is a top-level domain: browsers reject
	// cookies scoped to it, and it would put every host under that TLD in reach of
	// the redirect logic. A single-label portal host itself (intranet deployments)
	// is fine.
	if labelCount(s.CookieDomain) < 2 && labelCount(s.CookieDomain) < labelCount(host) {
		return errors.New("session.cookie_domain must not be a top-level domain (use the registrable domain, e.g. example.com)")
	}
	if s.Lifetime == 0 {
		s.Lifetime = 12 * time.Hour
	}

	p := &c.Passkey
	if p.Store != "" {
		if p.RPID == "" {
			p.RPID = s.CookieDomain
		}
		p.RPID = strings.ToLower(strings.TrimSuffix(p.RPID, "."))
		if net.ParseIP(p.RPID) != nil {
			return errors.New("passkey.rp_id must be a domain name, not an IP address")
		}
		if host != p.RPID && !strings.HasSuffix(host, "."+p.RPID) {
			return errors.New("passkey.rp_id must equal the host of external_url or a parent of it")
		}
		if labelCount(p.RPID) < 2 && labelCount(p.RPID) < labelCount(host) {
			return errors.New("passkey.rp_id must not be a top-level domain")
		}
		if p.RPName == "" {
			p.RPName = "Sesame"
		}
		if p.RegisterMaxAge < 0 {
			return errors.New("passkey.register_max_age must not be negative")
		}
		if p.RegisterMaxAge == 0 {
			p.RegisterMaxAge = 5 * time.Minute
		}
	}

	t := &c.Token
	if t.Length == 0 {
		t.Length = 8
	}
	if t.Length < 6 || t.Length > 16 {
		return errors.New("token.length must be between 6 and 16")
	}
	if t.TTL == 0 {
		t.TTL = 10 * time.Minute
	}
	if t.MaxAttempts == 0 {
		t.MaxAttempts = 5
	}
	if t.RateLimitPerHour == 0 {
		t.RateLimitPerHour = 5
	}

	m := &c.SMTP
	if m.Host == "" {
		return errors.New("smtp.host is required")
	}
	if m.TLS == "" {
		m.TLS = "starttls"
	}
	switch m.TLS {
	case "starttls", "tls", "none":
	default:
		return errors.New(`smtp.tls must be "starttls", "tls" or "none"`)
	}
	if m.Port == 0 {
		m.Port = map[string]int{"starttls": 587, "tls": 465, "none": 25}[m.TLS]
	}
	if _, err := mail.ParseAddress(m.From); err != nil {
		return fmt.Errorf("smtp.from: %w", err)
	}

	c.users = map[string]User{}
	for i, u := range c.Users {
		e, err := normalizeEmail(u.Email)
		if err != nil {
			return fmt.Errorf("users[%d]: %w", i, err)
		}
		u.Email = e
		if _, dup := c.users[e]; dup {
			return fmt.Errorf("users[%d]: duplicate email %q", i, e)
		}
		c.users[e] = u
	}
	if len(c.users) == 0 {
		return errors.New("configure at least one [[users]] entry")
	}
	if len(c.Access) == 0 {
		return errors.New("configure at least one [[access]] rule (hosts without a rule are denied)")
	}
	for i := range c.Access {
		r := &c.Access[i]
		r.Domain = strings.ToLower(strings.TrimSpace(r.Domain))
		if r.Domain == "" || strings.ContainsAny(r.Domain, "/: ") || (strings.Contains(r.Domain, "*") && !strings.HasPrefix(r.Domain, "*.")) {
			return fmt.Errorf("access[%d]: invalid domain %q", i, r.Domain)
		}
		// A wildcard over a bare TLD ("*.com") would grant every host under it.
		if rest, ok := strings.CutPrefix(r.Domain, "*."); ok && labelCount(rest) < 2 && rest != s.CookieDomain {
			return fmt.Errorf("access[%d]: wildcard domain %q must be under a registrable domain", i, r.Domain)
		}
		if len(r.Subject) == 0 {
			return fmt.Errorf("access[%d]: subject must not be empty", i)
		}
		for j, sub := range r.Subject {
			kind, val, _ := strings.Cut(sub, ":")
			switch {
			case sub == "*":
			case kind == "user" && val != "":
				r.Subject[j] = "user:" + strings.ToLower(val)
			case kind == "group" && val != "":
			default:
				return fmt.Errorf(`access[%d]: invalid subject %q (want "user:<email>", "group:<name>" or "*")`, i, sub)
			}
		}
		for k, v := range r.Headers {
			if !validHeaderName(k) {
				return fmt.Errorf("access[%d]: invalid header name %q", i, k)
			}
			if rest := headerPlaceholder.ReplaceAllString(v, ""); strings.ContainsAny(rest, "{}") {
				return fmt.Errorf("access[%d]: header %q: unknown placeholder in %q (want {email}, {user}, {name} or {groups})", i, k, v)
			}
		}
	}
	return nil
}

var headerPlaceholder = regexp.MustCompile(`\{(email|user|name|groups)\}`)

// validHeaderName accepts RFC 9110 tokens and refuses names that would
// interfere with the proxied request framing.
func validHeaderName(k string) bool {
	if k == "" {
		return false
	}
	for _, r := range k {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r)) {
			return false
		}
	}
	switch strings.ToLower(k) {
	case "host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "set-cookie", "cookie":
		return false
	}
	return true
}

// Lookup returns the configured user for an email address.
func (c *Config) Lookup(email string) (User, bool) {
	u, ok := c.users[email]
	return u, ok
}

// PasskeysEnabled reports whether passkey authentication and management are
// configured. The feature is opt-in: without a store path there is nowhere to
// keep credential records, so every passkey route stays unregistered.
func (c *Config) PasskeysEnabled() bool { return c.Passkey.Store != "" }

func normalizeEmail(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 254 || strings.ContainsAny(s, "\r\n") {
		return "", errors.New("invalid email address")
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s {
		return "", errors.New("invalid email address")
	}
	return strings.ToLower(s), nil
}

// labelCount returns the number of DNS labels in a host, ignoring a trailing dot.
func labelCount(host string) int {
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return 0
	}
	return strings.Count(host, ".") + 1
}

// weakSecret reports whether secret has too little variety to be a random key.
func weakSecret(secret []byte) bool {
	seen := map[byte]struct{}{}
	for _, b := range secret {
		seen[b] = struct{}{}
	}
	return len(seen) < 8
}

// Authorize reports whether user may access the given host.
func (c *Config) Authorize(u User, host string) bool {
	return len(c.grants(u, host)) > 0
}

// ExtraHeaders returns the headers configured on the rules that grant user
// access to host, in rule order (a later rule wins on the same header name).
func (c *Config) ExtraHeaders(u User, host string) http.Header {
	name := u.Name
	if name == "" {
		name = u.Email
	}
	local, _, _ := strings.Cut(u.Email, "@")
	rep := strings.NewReplacer("{email}", u.Email, "{user}", local, "{name}", name, "{groups}", strings.Join(u.Groups, ","))
	var out http.Header
	for _, r := range c.grants(u, host) {
		for k, v := range r.Headers {
			if out == nil {
				out = http.Header{}
			}
			out.Set(k, stripControl(rep.Replace(v)))
		}
	}
	return out
}

func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// grants returns the rules that match host and include user as a subject.
func (c *Config) grants(u User, host string) []AccessRule {
	var out []AccessRule
	host = strings.ToLower(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	for _, r := range c.Access {
		if !domainMatches(r.Domain, host) {
			continue
		}
		for _, sub := range r.Subject {
			kind, val, _ := strings.Cut(sub, ":")
			if sub == "*" || (kind == "user" && val == u.Email) || (kind == "group" && slices.Contains(u.Groups, val)) {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

func domainMatches(pattern, host string) bool {
	if suffix, ok := strings.CutPrefix(pattern, "*"); ok {
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return pattern == host
}

package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	defaultHTTPHost = "127.0.0.1"
	defaultHTTPPort = 8080
	defaultJobWait  = 120 * time.Second

	// defaultRequestTimeout is the PANOS_REQUEST_TIMEOUT default: the longest one
	// request to the device may take, from connecting to the last response byte.
	defaultRequestTimeout = 300 * time.Second

	// minHTTPTokenLen is the shortest MCP_HTTP_TOKEN, in characters, accepted on
	// the http transport.
	minHTTPTokenLen = 32

	// maxWaitSec caps every whole-seconds duration setting (PANOS_JOB_WAIT,
	// PANOS_REQUEST_TIMEOUT) at 24 hours. An upper bound is required, not merely
	// tidy: time.Duration is int64 nanoseconds, so sec * time.Second overflows
	// above math.MaxInt64/int64(time.Second) = 9223372036 and wraps to a negative
	// duration, which a positivity check placed before the multiplication cannot
	// see. A negative deadline expires immediately, and time.NewTicker panics on a
	// non-positive duration.
	maxWaitSec = 24 * 60 * 60

	minPort = 1
	maxPort = 65535

	transportStdio = "stdio"
	transportHTTP  = "http"
)

// Config holds the server configuration, loaded from environment variables. It
// carries an API key and a password, so it redacts them on the fmt and slog
// paths; see LogValue for what that does and does not cover.
type Config struct {
	Host     string
	Port     int
	APIKey   string `json:"-"`
	Username string
	// Password and APIKey are json:"-" because encoding/json consults neither
	// slog.LogValuer nor fmt.Stringer. Without the tag, a Config nested inside
	// another struct that is logged through a JSON handler prints both in full.
	Password   string `json:"-"`
	SkipVerify bool
	// SkipVerifySource names the variable that set SkipVerify (PANOS_SKIP_VERIFY
	// or the pango alias PANOS_SKIP_VERIFY_CERTIFICATE) so a startup warning can
	// report which variable disabled TLS verification. Empty when neither is set.
	SkipVerifySource string
	CACert           string
	// ClientCert and ClientKey are the paths to the PEM client certificate (leaf
	// first, optional chain) and its unencrypted private key, presented to the
	// device for mutual TLS (PANOS_CLIENT_CERT, PANOS_CLIENT_KEY). Paths only, never
	// key material.
	ClientCert string
	ClientKey  string
	ReadOnly   bool
	JobWait    time.Duration
	// RequestTimeout bounds one request to the device, connect to last response
	// byte (PANOS_REQUEST_TIMEOUT).
	RequestTimeout time.Duration
	Transport      string
	HTTPHost       string
	HTTPPort       int
	// HTTPToken, when set, is the bearer token the http transport requires on
	// /mcp. It is a secret: json:"-" for the same reason as APIKey and Password,
	// and LogValue reports only http_token_set (issue #5).
	HTTPToken string `json:"-"`
	LogLevel  slog.Level
}

// LogValue implements slog.LogValuer. It reports whether the API key and the
// password are present, never their values, which covers every fmt verb except
// %#v, and slog attributes. %#v still prints the struct fields verbatim.
//
// The receiver must be a value rather than a pointer: with a pointer receiver,
// logging a Config instead of a *Config silently bypasses redaction and prints
// the credentials. The copy happens only on a log call, never in a hot path.
//
//nolint:gocritic // hugeParam: value receiver is required for redaction, see above.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("host", c.Host),
		slog.Int("port", c.Port),
		slog.Bool("api_key_set", c.APIKey != ""),
		slog.String("username", c.Username),
		slog.Bool("password_set", c.Password != ""),
		slog.Bool("skip_verify", c.SkipVerify),
		slog.String("ca_cert", c.CACert),
		slog.String("client_cert", c.ClientCert),
		slog.String("client_key", c.ClientKey),
		slog.Bool("read_only", c.ReadOnly),
		slog.Duration("job_wait", c.JobWait),
		slog.Duration("request_timeout", c.RequestTimeout),
		slog.String("transport", c.Transport),
		slog.String("http_host", c.HTTPHost),
		slog.Int("http_port", c.HTTPPort),
		slog.Bool("http_token_set", c.HTTPToken != ""),
		slog.String("log_level", c.LogLevel.String()),
	)
}

// String implements fmt.Stringer so that %v and %+v redact the credentials too.
// slog.LogValuer alone does not cover fmt verbs.
func (c Config) String() string { return c.LogValue().String() }

// LoadConfig reads configuration from environment variables. Authentication is
// an API key, or a username and password pair. When an API key and a username
// are both supplied the API key is what pango ends up using, so the pair is
// accepted rather than rejected. PANOS_HOSTNAME and PANOS_SKIP_VERIFY_CERTIFICATE
// are accepted as fallback aliases for PANOS_HOST and PANOS_SKIP_VERIFY, and the
// log level is read from PANOS_LOG_LEVEL only (issue #4); these are the names
// pango reads under Client.CheckEnvironment (pango
// v0.10.3-0.20261019143115-98917c80781c, client.go:161,269,1141, read 2026-12-04).
func LoadConfig() (Config, error) {
	// Trim the string inputs. A value like " " would otherwise satisfy a
	// non-empty check and fail much later, at connection time, with a URL error
	// instead of a configuration error. Password is deliberately not trimmed:
	// leading or trailing whitespace can be part of a real password.
	//
	// PANOS_HOST is primary; PANOS_HOSTNAME is accepted as a fallback alias
	// because it is the name pango itself reads (issue #4).
	host, _ := envFirst("PANOS_HOST", "PANOS_HOSTNAME")
	cfg := Config{
		Host:       host,
		APIKey:     strings.TrimSpace(os.Getenv("PANOS_API_KEY")),
		Username:   strings.TrimSpace(os.Getenv("PANOS_USERNAME")),
		Password:   os.Getenv("PANOS_PASSWORD"),
		CACert:     strings.TrimSpace(os.Getenv("PANOS_CA_CERT")),
		ClientCert: strings.TrimSpace(os.Getenv("PANOS_CLIENT_CERT")),
		ClientKey:  strings.TrimSpace(os.Getenv("PANOS_CLIENT_KEY")),
		HTTPHost:   envOr("MCP_HTTP_HOST", defaultHTTPHost),
		HTTPToken:  strings.TrimSpace(os.Getenv("MCP_HTTP_TOKEN")),
		// ReadOnly defaults to true so writes are opt-in (issue #3). The assignment
		// below overwrites it in the normal path; keeping the safe value here means
		// that if that assignment is ever removed, the server fails closed
		// (read-only) rather than open.
		ReadOnly: true,
	}

	if cfg.Host == "" {
		return Config{}, errors.New("PANOS_HOST (or PANOS_HOSTNAME) environment variable is required")
	}
	if cfg.APIKey == "" {
		if cfg.Username == "" {
			return Config{}, errors.New("PANOS_USERNAME environment variable is required (or set PANOS_API_KEY)")
		}
		if cfg.Password == "" {
			return Config{}, errors.New("PANOS_PASSWORD environment variable is required (or set PANOS_API_KEY)")
		}
	}

	var err error
	// An unset port stays 0. pango builds the API URL without a port component
	// when Client.Port is 0, leaving net/http to apply the scheme default
	// (pango v0.10.3-0.20261019143115-98917c80781c, client.go:308-312, read
	// 2026-12-04). A value that IS set must be a usable port.
	if cfg.Port, err = portEnv("PANOS_PORT", 0); err != nil {
		return Config{}, err
	}
	if cfg.SkipVerify, cfg.SkipVerifySource, err = parseBoolEnvFirst("PANOS_SKIP_VERIFY", "PANOS_SKIP_VERIFY_CERTIFICATE"); err != nil {
		return Config{}, err
	}
	// Writes are opt-in (issue #3): readOnlyFromEnv returns read-only unless
	// PANOS_ALLOW_WRITES=true. The ReadOnly default set above explains why a lost
	// assignment fails closed.
	if cfg.ReadOnly, err = readOnlyFromEnv(); err != nil {
		return Config{}, err
	}

	if cfg.JobWait, err = secondsEnv("PANOS_JOB_WAIT", defaultJobWait); err != nil {
		return Config{}, err
	}
	if cfg.RequestTimeout, err = secondsEnv("PANOS_REQUEST_TIMEOUT", defaultRequestTimeout); err != nil {
		return Config{}, err
	}

	cfg.Transport = envOr("MCP_TRANSPORT", transportStdio)
	switch cfg.Transport {
	case transportStdio, transportHTTP:
	default:
		return Config{}, fmt.Errorf("invalid MCP_TRANSPORT value %q: expected %s/%s",
			cfg.Transport, transportStdio, transportHTTP)
	}

	if cfg.HTTPPort, err = portEnv("MCP_HTTP_PORT", defaultHTTPPort); err != nil {
		return Config{}, err
	}
	// Cross-field TLS and http-auth invariants that a per-field parse cannot check
	// (issues #8, #5).
	if verr := validateTLSAndAuth(&cfg); verr != nil {
		return Config{}, verr
	}
	// Read PANOS_LOG_LEVEL only, never a bare LOG_LEVEL (issue #4): MCP clients
	// pass their own environment down, so an unrelated LOG_LEVEL would otherwise
	// change this server's verbosity. Unlike the host and skip-verify aliases,
	// there is deliberately no fallback here; ignoring the inherited name is the
	// fix, and the namespaced name matches pango's own PANOS_LOG_LEVEL.
	if cfg.LogLevel, err = levelEnv("PANOS_LOG_LEVEL", slog.LevelInfo); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// envOr returns the trimmed value of the environment variable key, or fallback
// when the variable is unset, empty, or only whitespace.
func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// envFirst returns the trimmed value of the first non-empty variable, checking
// primary first and then each alias in order, together with the name it came
// from (so a caller can attribute a parse error to the variable that actually
// carried the value). When none is set it returns "" and the primary name.
// Aliases exist to honour pango's own environment contract (issue #4): the
// project's own name stays primary and wins, the pango name is a fallback. The
// primary parameter is separate from the variadic aliases so a zero-name call
// cannot compile.
func envFirst(primary string, aliases ...string) (value, from string) {
	if v := strings.TrimSpace(os.Getenv(primary)); v != "" {
		return v, primary
	}
	for _, n := range aliases {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v, n
		}
	}
	return "", primary
}

// parseBoolEnvFirst parses the first set variable among primary and aliases as a
// boolean, primary first. It resolves only the NAME through envFirst and then
// reuses parseBoolEnv, so trimming, the empty-means-false rule, and the error
// message format all stay single-sourced. It also returns that name (from), so a
// caller can report which variable supplied a security-relevant value. A parse
// failure is reported against the variable that actually carried the value, so
// an operator using only a pango alias is pointed at the alias, never at a
// primary they never set.
func parseBoolEnvFirst(primary string, aliases ...string) (value bool, from string, err error) {
	raw, name := envFirst(primary, aliases...)
	if raw == "" {
		// Nothing set: report no source, so from stays empty and cannot be mistaken
		// for a variable that supplied the value.
		return false, "", nil
	}
	value, err = parseBoolEnv(name)
	return value, name, err
}

// intEnv parses an integer environment variable, returning def when the
// variable is unset or empty.
func intEnv(key string, def int) (int, error) {
	s := strings.TrimSpace(os.Getenv(key))
	if s == "" {
		return def, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("invalid %s value %q: expected an integer", key, s)
	}
	return n, nil
}

// secondsEnv parses an environment variable holding whole seconds, returning def
// when it is unset or empty. A value that is present must be in the range 1 to
// maxWaitSec, which also keeps the conversion to a Duration from overflowing.
func secondsEnv(key string, def time.Duration) (time.Duration, error) {
	n, err := intEnv(key, int(def/time.Second))
	if err != nil {
		return 0, err
	}
	if n < 1 || n > maxWaitSec {
		return 0, fmt.Errorf("%s must be between 1 and %d seconds, got %d", key, maxWaitSec, n)
	}
	return time.Duration(n) * time.Second, nil
}

// portEnv parses a TCP port environment variable, returning def when the
// variable is unset or empty. A value that is present must be in the range 1 to
// 65535. def is returned unchecked, so a caller may pass 0 to leave the port
// unset and let the transport pick the scheme default.
func portEnv(key string, def int) (int, error) {
	if strings.TrimSpace(os.Getenv(key)) == "" {
		return def, nil
	}
	// Pass 0 rather than def: the variable is known to be set here, so intEnv's
	// fallback is unreachable, and passing def would send it through the range
	// check below, which def is documented to skip.
	n, err := intEnv(key, 0)
	if err != nil {
		return 0, err
	}
	if n < minPort || n > maxPort {
		return 0, fmt.Errorf("%s must be between %d and %d, got %d", key, minPort, maxPort, n)
	}
	return n, nil
}

// parseBoolEnv reads a boolean environment variable. An unset or empty value
// yields false with no error; any other value is parsed with strconv.ParseBool
// so that a typo fails loudly at startup instead of silently reading as false.
func parseBoolEnv(name string) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return false, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("invalid %s value %q: expected true/false", name, raw)
	}
	return v, nil
}

// readOnlyFromEnv resolves the read-only setting. Writes are opt-in via
// PANOS_ALLOW_WRITES (issue #3): absent or empty means read-only, so a typo in
// the variable NAME fails safe; a typo in the VALUE still fails loudly through
// parseBoolEnv. A lingering PANOS_READ_ONLY aborts startup rather than being
// silently ignored: it governed the same safety property under the old
// contract, so disregarding it could leave the server in a mode the operator
// did not intend. Forcing a conscious migration is the point of issue #3.
//
// Both error paths return true (read-only), so the helper fails safe in
// isolation: a caller that logged the error instead of aborting would still get
// read-only, not writes.
func readOnlyFromEnv() (bool, error) {
	if strings.TrimSpace(os.Getenv("PANOS_READ_ONLY")) != "" {
		return true, errors.New(
			"PANOS_READ_ONLY has been removed: writes are disabled unless PANOS_ALLOW_WRITES=true; unset PANOS_READ_ONLY")
	}
	allowWrites, err := parseBoolEnv("PANOS_ALLOW_WRITES")
	if err != nil {
		return true, err
	}
	return !allowWrites, nil
}

// validateTLSAndAuth enforces the cross-field invariants that a per-field parse
// cannot: PANOS_SKIP_VERIFY and PANOS_CA_CERT are mutually exclusive, a CA bundle
// must be readable and hold a certificate, PANOS_CLIENT_CERT and PANOS_CLIENT_KEY
// are set both or neither and must load as a matching pair with an unencrypted
// key, an http transport bound to a non-loopback interface requires
// MCP_HTTP_TOKEN, and on the http transport a token must be at least
// minHTTPTokenLen characters.
func validateTLSAndAuth(cfg *Config) error {
	// A CA bundle is pointless when verification is disabled, and pango cannot
	// honour both at once, so silently ignoring one would hide an operator mistake
	// (issue #8).
	if cfg.SkipVerify && cfg.CACert != "" {
		return errors.New(
			"PANOS_SKIP_VERIFY=true and PANOS_CA_CERT are mutually exclusive: unset one of them")
	}
	// Validate the CA bundle at load time so a bad path or a non-PEM file surfaces
	// as a uniform configuration error at startup rather than at first connect,
	// after the server has already reported itself healthy (issue #8).
	// buildPangoClient re-runs loadCACertPool to build the pool it actually uses.
	if cfg.CACert != "" {
		if _, err := loadCACertPool(cfg.CACert); err != nil {
			return err
		}
	}
	// Same contract for the client certificate; buildPangoClient reloads it.
	if _, err := loadClientCert(cfg.ClientCert, cfg.ClientKey); err != nil {
		return err
	}
	// The http transport exposes tools that read and modify firewall policy, so a
	// non-loopback bind without a token must not start (issue #5). Fail closed; a
	// token on a loopback bind is allowed (opt-in auth), and a stdio server ignores
	// MCP_HTTP_HOST entirely, so only the http transport is guarded.
	if cfg.Transport == transportHTTP && cfg.HTTPToken == "" && !isLoopback(cfg.HTTPHost) {
		return fmt.Errorf(
			"MCP_HTTP_TOKEN is required when MCP_HTTP_HOST (%q) is not a loopback address", cfg.HTTPHost)
	}
	// The length is counted on the trimmed value (LoadConfig trims it). The message
	// never carries the token or its length.
	if cfg.Transport == transportHTTP && cfg.HTTPToken != "" && utf8.RuneCountInString(cfg.HTTPToken) < minHTTPTokenLen {
		return fmt.Errorf(
			"MCP_HTTP_TOKEN must be at least %d characters; generate one with: openssl rand -hex 32", minHTTPTokenLen)
	}
	return nil
}

// isLoopback reports whether host is a loopback bind address: "localhost"
// (case-insensitive) or a literal IP in a loopback range (127.0.0.0/8 or ::1).
// Anything else, including an empty string, "0.0.0.0" (all interfaces), a
// hostname, and an IPv6 literal carrying a zone id (net.ParseIP rejects the
// zone form, so it is not recognised as loopback), is treated as non-loopback.
// That makes the MCP_HTTP_TOKEN guard fail closed on anything it cannot prove
// is loopback.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// loadCACertPool reads the PEM bundle at path into a fresh certificate pool. It
// rejects an unreadable file and a file from which zero certificates parse,
// naming PANOS_CA_CERT so the operator knows which variable to fix (issue #8).
func loadCACertPool(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path) //nolint:gosec // G304: the CA path is an explicit operator-supplied config value (PANOS_CA_CERT), read once at startup
	if err != nil {
		// Drop the path: a PEM pasted here instead of a path (a combined certificate
		// and key, say) would otherwise be echoed into the startup error log.
		if pe, ok := errors.AsType[*fs.PathError](err); ok {
			err = pe.Err
		}
		return nil, fmt.Errorf("reading PANOS_CA_CERT: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no certificates parsed from PANOS_CA_CERT file %s", path)
	}
	return pool, nil
}

// loadClientCert loads the mutual TLS client certificate from the PEM files at
// certPath (leaf first, optional chain) and keyPath (unencrypted key). It returns
// nil when both paths are empty and an error when only one is set, so a half
// pair fails closed for every caller. Errors name the variable to fix and carry
// neither file contents nor the configured paths.
func loadClientCert(certPath, keyPath string) ([]tls.Certificate, error) {
	switch {
	case certPath == "" && keyPath == "":
		return nil, nil
	case keyPath == "":
		return nil, errors.New("PANOS_CLIENT_CERT is set but PANOS_CLIENT_KEY is not: set both or neither")
	case certPath == "":
		return nil, errors.New("PANOS_CLIENT_KEY is set but PANOS_CLIENT_CERT is not: set both or neither")
	}
	// Both read errors drop the path: a PEM pasted into either variable instead of
	// a path (a key, or a combined certificate and key) would otherwise be echoed
	// into the startup error log.
	certPEM, err := os.ReadFile(certPath) //nolint:gosec // G304: the client certificate path is an explicit operator-supplied config value (PANOS_CLIENT_CERT), read once at startup
	if err != nil {
		if pe, ok := errors.AsType[*fs.PathError](err); ok {
			err = pe.Err
		}
		return nil, fmt.Errorf("reading PANOS_CLIENT_CERT: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath) //nolint:gosec // G304: the client key path is an explicit operator-supplied config value (PANOS_CLIENT_KEY), read once at startup
	if err != nil {
		if pe, ok := errors.AsType[*fs.PathError](err); ok {
			err = pe.Err
		}
		return nil, fmt.Errorf("reading PANOS_CLIENT_KEY: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		if isEncryptedKeyPEM(keyPEM) {
			return nil, errors.New("PANOS_CLIENT_KEY holds an encrypted private key, which the server cannot decrypt: " +
				"convert it to an unencrypted PEM key")
		}
		return nil, fmt.Errorf("loading the client certificate from PANOS_CLIENT_CERT and PANOS_CLIENT_KEY: %w", err)
	}
	return []tls.Certificate{cert}, nil
}

// isEncryptedKeyPEM reports whether the first private key block in keyPEM, by
// the rule crypto/tls uses to find the key (type "PRIVATE KEY" or ending in
// " PRIVATE KEY"), is encrypted: a PKCS#8 "ENCRYPTED PRIVATE KEY" block, or a
// legacy block with an ENCRYPTED Proc-Type header.
func isEncryptedKeyPEM(keyPEM []byte) bool {
	for {
		var block *pem.Block
		block, keyPEM = pem.Decode(keyPEM)
		if block == nil {
			return false
		}
		if block.Type == "PRIVATE KEY" || strings.HasSuffix(block.Type, " PRIVATE KEY") {
			return block.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED")
		}
	}
}

// levelEnv parses a slog level, returning def when the variable is unset or
// empty. slog.Level.UnmarshalText accepts debug/info/warn/error in any case,
// plus offsets such as ERROR+2, and rejects everything else, so a typo fails at
// startup rather than silently resolving to the default level.
func levelEnv(key string, def slog.Level) (slog.Level, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(raw)); err != nil {
		return 0, fmt.Errorf("invalid %s value %q: expected debug/info/warn/error, optionally with an offset such as ERROR+2", key, raw)
	}
	return lvl, nil
}

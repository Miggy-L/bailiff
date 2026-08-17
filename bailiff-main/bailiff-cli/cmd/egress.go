package cmd

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// egressConfig is the top-level "egress" section of the config file: the
// project's outbound-traffic policy for model calls. Bailiff's guarantee is
// layered. Launch-time (L1): in an enforcing mode, every configured endpoint —
// agent env vars that hold URLs, and the judge backend's endpoint — must match
// the allow list, or the session/judge call is refused before any process
// starts. Dial-time (L2): HTTP clients bailiff itself opens (native judge
// backends) are built by egressHTTPClient and physically cannot connect to a
// host outside the allow list. What remains is the vendor CLIs bailiff
// launches: third-party code whose sockets bailiff cannot confine — that final
// layer belongs to the agency network boundary. See docs/EGRESS.md.
type egressConfig struct {
	Mode  string   `json:"mode"`
	Allow []string `json:"allow"`
}

// The egress modes. "off" (or an absent section) is today's behavior: env
// injection with no validation. "enforce" turns the allow list on. "offline"
// is enforce with the list forced to loopback: nothing bailiff configures or
// dials may leave the machine.
const (
	egressModeOff     = "off"
	egressModeEnforce = "enforce"
	egressModeOffline = "offline"
)

// requireConfigEnvVar, when set to 1, makes a missing config file an error
// instead of an empty policy. A deleted config file cannot otherwise fail
// closed (nothing is left to say what the policy was); fleet-managed installs
// set this in the system profile so the file's absence refuses the session.
const requireConfigEnvVar = "BAILIFF_REQUIRE_CONFIG"

// enforcing reports whether the allow list is in force.
func (e egressConfig) enforcing() bool {
	return e.Mode == egressModeEnforce || e.Mode == egressModeOffline
}

// offline reports whether only loopback egress is permitted.
func (e egressConfig) offline() bool {
	return e.Mode == egressModeOffline
}

// validate rejects a garbled egress section at load time, so a policy typo
// fails the session rather than degrading into no policy. Enforce with an
// empty allow list is an error (an empty list would deny everything, which is
// never what a committed config means); offline pins the list to loopback, so
// naming a remote host there is a contradiction worth refusing loudly.
func (e egressConfig) validate() error {
	switch e.Mode {
	case "", egressModeOff:
		return nil
	case egressModeEnforce:
		if len(e.Allow) == 0 {
			return fmt.Errorf(`egress mode "enforce" requires a non-empty "allow" list`)
		}
		return nil
	case egressModeOffline:
		for _, entry := range e.Allow {
			host, _ := splitHostPort(strings.ToLower(strings.TrimSpace(entry)))
			if !isLoopbackHost(host) {
				return fmt.Errorf(`egress mode "offline" permits only loopback, but the allow list names %q`, entry)
			}
		}
		return nil
	default:
		return fmt.Errorf(`unknown egress mode %q (want "off", "enforce", or "offline")`, e.Mode)
	}
}

// hostAllowed reports whether a host (optionally host:port) may be dialed
// under this policy. Loopback is always allowed — local models are the point
// of offline mode, and a loopback dial cannot exfiltrate. Allow entries match
// case-insensitively: an exact hostname, an exact host:port (a port-less entry
// matches any port), or a "*.suffix" wildcard covering any subdomain but not
// the bare suffix itself. IP literals compare exactly.
func (e egressConfig) hostAllowed(hostport string) bool {
	if !e.enforcing() {
		return true
	}
	host, port := splitHostPort(strings.ToLower(hostport))
	if isLoopbackHost(host) {
		return true
	}
	if e.offline() {
		return false
	}
	for _, raw := range e.Allow {
		entry := strings.ToLower(strings.TrimSpace(raw))
		if suffix, ok := strings.CutPrefix(entry, "*."); ok {
			if strings.HasSuffix(host, "."+suffix) {
				return true
			}
			continue
		}
		allowHost, allowPort := splitHostPort(entry)
		if host == allowHost && (allowPort == "" || allowPort == port) {
			return true
		}
	}
	return false
}

// checkEnvValue enforces the allow list on one configured agent env value
// (L1). Only values that parse as http(s) URLs are endpoints; everything else
// in the env map — feature flags, cert paths, tokens — is not routing and is
// ignored.
func (e egressConfig) checkEnvValue(agent, key, value string) error {
	if !e.enforcing() {
		return nil
	}
	host, ok := urlHost(value)
	if !ok {
		return nil
	}
	if !e.hostAllowed(host) {
		return fmt.Errorf("egress policy: agent %q env %s points at %q, which is not in the %s allow list", agent, key, host, configFile)
	}
	return nil
}

// checkEndpoint enforces the allow list on an endpoint bailiff itself will
// call, named by what for the error message.
func (e egressConfig) checkEndpoint(what, hostport string) error {
	if !e.hostAllowed(hostport) {
		return fmt.Errorf("egress policy: %s %q is not in the %s allow list", what, hostport, configFile)
	}
	return nil
}

// splitHostPort splits host[:port], tolerating a bare host (including a bare
// IPv6 literal, which net.SplitHostPort rejects).
func splitHostPort(hostport string) (host, port string) {
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		return h, p
	}
	return strings.Trim(hostport, "[]"), ""
}

// isLoopbackHost reports whether host names the local machine.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// urlHost extracts host[:port] from a value if and only if it parses as an
// http(s) URL with a host.
func urlHost(value string) (string, bool) {
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	return u.Host, true
}

// egressHTTPTimeout bounds bailiff's own judge calls. Generous because local
// models on modest hardware can take a while over a 30k-char diff.
const egressHTTPTimeout = 120 * time.Second

// egressHTTPClient builds the client for every HTTP request bailiff itself
// makes (L2). The allow list is enforced in the dialer, on the hostname
// bailiff was asked to connect to and before DNS resolution — so no request,
// including redirects and an SDK's internal calls (credential endpoints), can
// reach a non-allowlisted host from this process. Proxy support is
// deliberately absent: a proxy would be dialed in place of the target and
// blind the check. Denied dials are audited best-effort as egress_denied.
func egressHTTPClient(e egressConfig, agent string) *http.Client {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !e.hostAllowed(addr) {
			detail := fmt.Sprintf("refused dial to %s: not in %s allow list", addr, configFile)
			appendAudit(auditEntry{Kind: "egress_denied", Agent: agent, Detail: detail})
			return nil, fmt.Errorf("egress policy: %s", detail)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	return &http.Client{
		Timeout:   egressHTTPTimeout,
		Transport: &http.Transport{DialContext: dial},
		// the dialer would catch a redirect's connection anyway; checking here
		// too yields a clear error instead of a denied-dial deep in a transfer
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !e.hostAllowed(req.URL.Host) {
				return fmt.Errorf("egress policy: refused redirect to %s: not in %s allow list", req.URL.Host, configFile)
			}
			return nil
		},
	}
}

// checkConfigNotDeleted is the launch-time tripwire for the deleted-config
// gap: if the config file is gone but the audit log's most recent
// session_start recorded an enforcing egress mode, the deletion is treated as
// tampering (or an accident worth stopping) and the session is refused. This
// is a heuristic, not cryptography — whoever can delete the config can delete
// the log — but it turns the silent downgrade into a loud one. Repos that
// never enforced are unaffected.
func checkConfigNotDeleted() error {
	if _, err := os.Stat(configFile); err == nil || !os.IsNotExist(err) {
		return nil
	}
	last, ok := lastSessionStart()
	if !ok {
		return nil
	}
	if last.EgressMode == egressModeEnforce || last.EgressMode == egressModeOffline {
		return fmt.Errorf("%s is missing, but the audit log's last session ran with egress mode %q: refusing to run without a policy (restore the config file, or set egress.mode explicitly if the downgrade is intended)", configFile, last.EgressMode)
	}
	return nil
}

package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeConfigFileInPlace drops a config file into the current working
// directory, unlike writeConfig which moves to a fresh one — for tests that
// need the config and the audit log side by side.
func writeConfigFileInPlace(t *testing.T, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(configFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestHostAllowed(t *testing.T) {
	enforce := egressConfig{Mode: egressModeEnforce, Allow: []string{
		"bedrock-runtime.us-gov-west-1.amazonaws.com",
		"*.example.mil",
		"gw.internal:8443",
		"10.20.30.40",
	}}
	cases := []struct {
		host string
		want bool
	}{
		{"bedrock-runtime.us-gov-west-1.amazonaws.com", true},
		{"bedrock-runtime.us-gov-west-1.amazonaws.com:443", true}, // port-less entry matches any port
		{"BEDROCK-RUNTIME.US-GOV-WEST-1.AMAZONAWS.COM", true},     // case-insensitive
		{"bedrock-runtime.us-east-1.amazonaws.com", false},
		{"llm.example.mil", true},      // wildcard subdomain
		{"a.b.example.mil", true},      // wildcard covers deeper subdomains
		{"example.mil", false},         // wildcard does not cover the bare suffix
		{"evilexample.mil", false},     // suffix must be on a label boundary
		{"gw.internal:8443", true},     // exact host:port
		{"gw.internal:9000", false},    // entry with port pins the port
		{"gw.internal", false},         // no-port host does not match a ported entry
		{"10.20.30.40", true},          // IP literal exact
		{"10.20.30.41", false},         //
		{"localhost", true},            // loopback always allowed
		{"127.0.0.1:11434", true},      //
		{"[::1]:8080", true},           //
		{"anything.else.com", false},   //
	}
	for _, c := range cases {
		if got := enforce.hostAllowed(c.host); got != c.want {
			t.Errorf("enforce.hostAllowed(%q) = %v, want %v", c.host, got, c.want)
		}
	}

	off := egressConfig{}
	if !off.hostAllowed("anything.else.com") {
		t.Error("mode off must allow everything")
	}

	offline := egressConfig{Mode: egressModeOffline}
	if offline.hostAllowed("example.mil") {
		t.Error("offline must refuse non-loopback")
	}
	if !offline.hostAllowed("127.0.0.1:11434") {
		t.Error("offline must allow loopback")
	}
}

func TestEgressValidate(t *testing.T) {
	cases := []struct {
		name    string
		cfg     egressConfig
		wantErr bool
	}{
		{"absent", egressConfig{}, false},
		{"off", egressConfig{Mode: egressModeOff}, false},
		{"enforce with allow", egressConfig{Mode: egressModeEnforce, Allow: []string{"gw.internal"}}, false},
		{"enforce empty allow", egressConfig{Mode: egressModeEnforce}, true},
		{"offline no allow", egressConfig{Mode: egressModeOffline}, false},
		{"offline loopback allow", egressConfig{Mode: egressModeOffline, Allow: []string{"127.0.0.1:11434"}}, false},
		{"offline remote allow", egressConfig{Mode: egressModeOffline, Allow: []string{"gw.internal"}}, true},
		{"unknown mode", egressConfig{Mode: "strict"}, true},
	}
	for _, c := range cases {
		if err := c.cfg.validate(); (err != nil) != c.wantErr {
			t.Errorf("%s: validate() error = %v, wantErr %v", c.name, err, c.wantErr)
		}
	}
}

func TestCheckEnvValue(t *testing.T) {
	enforce := egressConfig{Mode: egressModeEnforce, Allow: []string{"gw.internal"}}
	cases := []struct {
		name    string
		cfg     egressConfig
		value   string
		wantErr bool
	}{
		{"mode off ignores URLs", egressConfig{}, "https://api.anthropic.com", false},
		{"allowed URL", enforce, "https://gw.internal/anthropic", false},
		{"denied URL", enforce, "https://api.anthropic.com", true},
		{"flag value ignored", enforce, "1", false},
		{"path value ignored", enforce, "/etc/pki/roots.pem", false},
		{"token value ignored", enforce, "sk-secret-token", false},
		{"offline denies remote URL", egressConfig{Mode: egressModeOffline}, "https://gw.internal/anthropic", true},
		{"offline allows loopback URL", egressConfig{Mode: egressModeOffline}, "http://127.0.0.1:4000", false},
	}
	for _, c := range cases {
		if err := c.cfg.checkEnvValue("claude", "SOME_URL", c.value); (err != nil) != c.wantErr {
			t.Errorf("%s: checkEnvValue(%q) error = %v, wantErr %v", c.name, c.value, err, c.wantErr)
		}
	}
}

func TestEgressClientDeniesDialAndAudits(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	client := egressHTTPClient(egressConfig{Mode: egressModeEnforce, Allow: []string{"allowed.example"}}, "claude")
	// the hostname is checked before any DNS resolution, so this must fail
	// fast with a policy error, not a resolution error
	_, err := client.Get("http://denied.example/")
	if err == nil || !strings.Contains(err.Error(), "egress policy") {
		t.Fatalf("expected egress policy denial, got: %v", err)
	}
	raw, err := os.ReadFile(auditLogFile)
	if err != nil {
		t.Fatalf("expected an egress_denied audit entry, log unreadable: %v", err)
	}
	var entry auditEntry
	if err := json.Unmarshal(raw[:len(raw)-1], &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Kind != "egress_denied" || entry.Agent != "claude" || !strings.Contains(entry.Detail, "denied.example") {
		t.Fatalf("unexpected audit entry: %+v", entry)
	}
}

func TestEgressClientAllowsLoopback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	// offline is the tightest mode; loopback must still work
	client := egressHTTPClient(egressConfig{Mode: egressModeOffline}, "claude")
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("loopback dial must be allowed in offline mode, got: %v", err)
	}
	resp.Body.Close()
}

func TestEgressClientRefusesRedirectOffPolicy(t *testing.T) {
	t.Chdir(t.TempDir())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://denied.example/", http.StatusFound)
	}))
	defer server.Close()
	client := egressHTTPClient(egressConfig{Mode: egressModeEnforce, Allow: []string{"allowed.example"}}, "claude")
	resp, err := client.Get(server.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("redirect to a non-allowlisted host must be refused")
	}
	if !strings.Contains(err.Error(), "egress policy") {
		t.Fatalf("expected egress policy error, got: %v", err)
	}
}

func TestCheckConfigNotDeleted(t *testing.T) {
	// no log, no config: nothing to trip
	t.Chdir(t.TempDir())
	if err := checkConfigNotDeleted(); err != nil {
		t.Fatalf("fresh directory must not trip, got: %v", err)
	}

	// last session enforced, config now missing: refuse
	appendAudit(auditEntry{Kind: "session_start", Agent: "claude", EgressMode: egressModeEnforce})
	if err := checkConfigNotDeleted(); err == nil {
		t.Fatal("missing config after an enforcing session must refuse the launch")
	}

	// config restored: launch proceeds
	writeConfigFileInPlace(t, `{"egress": {"mode": "enforce", "allow": ["gw.internal"]}}`)
	if err := checkConfigNotDeleted(); err != nil {
		t.Fatalf("present config must not trip, got: %v", err)
	}

	// a later non-enforcing session start clears the tripwire
	t.Chdir(t.TempDir())
	appendAudit(auditEntry{Kind: "session_start", Agent: "claude", EgressMode: egressModeEnforce})
	appendAudit(auditEntry{Kind: "session_start", Agent: "claude"})
	if err := checkConfigNotDeleted(); err != nil {
		t.Fatalf("only the most recent session_start counts, got: %v", err)
	}
}

package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/audit"
	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/hubwire"
)

// seedAuditLog writes n chained entries through the real append path, so the
// pushed lines carry genuine hashes the tests can assert against.
func seedAuditLog(t *testing.T, n int) {
	t.Helper()
	for range n {
		appendAudit(auditEntry{Kind: "review", Result: "clean", Verdict: "CLEAN", Query: "secret code"})
	}
}

// fakeHub is a minimal in-memory hub endpoint: verifies auth, tracks lastSeq,
// answers 409 on cursor mismatch, and records what it accepted.
type fakeHub struct {
	lastSeq  int
	requests []hubwire.PushRequest
}

func (f *fakeHub) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req hubwire.PushRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("bad push body: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		f.requests = append(f.requests, req)
		if req.FromSeq != f.lastSeq+1 {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(hubwire.PushResponse{LastSeq: f.lastSeq})
			return
		}
		f.lastSeq += len(req.Lines)
		_ = json.NewEncoder(w).Encode(hubwire.PushResponse{LastSeq: f.lastSeq})
	}
}

func hubTestConfig(url string) *bailiffConfig {
	return &bailiffConfig{Hub: hubConfig{URL: url, AuthEnv: "BAILIFF_TEST_HUB_TOKEN", Project: "proj"}}
}

func TestSyncToHubIncremental(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("BAILIFF_TEST_HUB_TOKEN", "test-token")
	hub := &fakeHub{}
	server := httptest.NewServer(hub.handler(t))
	defer server.Close()
	cfg := hubTestConfig(server.URL)

	seedAuditLog(t, 3)
	pushed, err := syncToHub(cfg, time.Second)
	if err != nil || pushed != 3 {
		t.Fatalf("first sync: want 3 pushed, got %d, err %v", pushed, err)
	}
	if len(hub.requests) != 1 || hub.requests[0].FromSeq != 1 || hub.requests[0].Project != "proj" {
		t.Fatalf("bad first push: %+v", hub.requests)
	}
	// the pushed head hash must be the hash of the raw local head line
	lines := auditLogLines()
	if hub.requests[0].HeadHash != audit.SHA256Hex(lines[len(lines)-1]) {
		t.Fatal("head hash must anchor the raw local chain head")
	}

	// nothing new: no lines travel
	pushed, err = syncToHub(cfg, time.Second)
	if err != nil || pushed != 0 {
		t.Fatalf("no-op sync: want 0 pushed, got %d, err %v", pushed, err)
	}

	// one more entry: only the delta travels
	seedAuditLog(t, 1)
	pushed, err = syncToHub(cfg, time.Second)
	if err != nil || pushed != 1 {
		t.Fatalf("delta sync: want 1 pushed, got %d, err %v", pushed, err)
	}
	last := hub.requests[len(hub.requests)-1]
	if last.FromSeq != 4 || len(last.Lines) != 1 {
		t.Fatalf("delta push must start at seq 4 with 1 line: %+v", last)
	}
}

// A lost cursor (fresh clone, deleted state file) must recover via the 409
// resync instead of failing or double-appending.
func TestSyncToHubResyncsAfterLostCursor(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("BAILIFF_TEST_HUB_TOKEN", "test-token")
	hub := &fakeHub{lastSeq: 2} // hub already holds seq 1-2
	server := httptest.NewServer(hub.handler(t))
	defer server.Close()

	seedAuditLog(t, 4)
	// no local state file: client naively starts at seq 1, hub answers 409
	pushed, err := syncToHub(hubTestConfig(server.URL), time.Second)
	if err != nil || pushed != 2 {
		t.Fatalf("want 2 pushed after resync, got %d, err %v", pushed, err)
	}
	last := hub.requests[len(hub.requests)-1]
	if last.FromSeq != 3 {
		t.Fatalf("resynced push must start at seq 3: %+v", last)
	}
}

// A hub claiming more entries than the local log holds is a hard error, not
// something to silently resync past.
func TestSyncToHubRefusesShorterLocalLog(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("BAILIFF_TEST_HUB_TOKEN", "test-token")
	hub := &fakeHub{lastSeq: 10}
	server := httptest.NewServer(hub.handler(t))
	defer server.Close()

	seedAuditLog(t, 2)
	if _, err := syncToHub(hubTestConfig(server.URL), time.Second); err == nil {
		t.Fatal("a hub ahead of the local log must be an error")
	}
}

func TestSyncToHubMetadataModeRedacts(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("BAILIFF_TEST_HUB_TOKEN", "test-token")
	hub := &fakeHub{}
	server := httptest.NewServer(hub.handler(t))
	defer server.Close()
	cfg := hubTestConfig(server.URL)
	cfg.Hub.Mode = hubwire.ModeMetadata

	seedAuditLog(t, 1)
	if _, err := syncToHub(cfg, time.Second); err != nil {
		t.Fatal(err)
	}
	var entry auditEntry
	if err := json.Unmarshal([]byte(hub.requests[0].Lines[0]), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Query != "" || entry.Verdict != "" {
		t.Fatalf("metadata mode must redact code-bearing fields: %+v", entry)
	}
	if entry.Result != "clean" || entry.Kind != "review" {
		t.Fatalf("metadata mode must keep structural fields: %+v", entry)
	}
	// the anchor still names the true local head, not the redacted bytes
	lines := auditLogLines()
	if hub.requests[0].HeadHash != audit.SHA256Hex(lines[0]) {
		t.Fatal("metadata push must anchor the raw local head hash")
	}
}

func TestHubConfigValidation(t *testing.T) {
	openEgress := egressConfig{}
	cases := []struct {
		name    string
		hub     hubConfig
		egress  egressConfig
		wantErr bool
	}{
		{"absent section", hubConfig{}, openEgress, false},
		{"fields without url", hubConfig{Mode: "full"}, openEgress, true},
		{"not a url", hubConfig{URL: "not a url"}, openEgress, true},
		{"bad mode", hubConfig{URL: "https://hub.corp", Mode: "partial"}, openEgress, true},
		{"valid", hubConfig{URL: "https://hub.corp", Mode: "metadata"}, openEgress, false},
		{"enforce, hub not allow-listed", hubConfig{URL: "https://hub.corp"},
			egressConfig{Mode: egressModeEnforce, Allow: []string{"other.corp"}}, true},
		{"enforce, hub allow-listed", hubConfig{URL: "https://hub.corp"},
			egressConfig{Mode: egressModeEnforce, Allow: []string{"hub.corp"}}, false},
		{"offline, loopback hub", hubConfig{URL: "http://127.0.0.1:9000"},
			egressConfig{Mode: egressModeOffline}, false},
		{"offline, remote hub", hubConfig{URL: "https://hub.corp"},
			egressConfig{Mode: egressModeOffline}, true},
	}
	for _, tc := range cases {
		if err := tc.hub.validate(tc.egress); (err != nil) != tc.wantErr {
			t.Errorf("%s: wantErr=%v, got %v", tc.name, tc.wantErr, err)
		}
	}
}

// The auth token must never be sent when auth_env is unset, and a named but
// empty env var must refuse the push rather than sending an empty bearer.
func TestSyncToHubEmptyTokenRefused(t *testing.T) {
	t.Chdir(t.TempDir())
	os.Unsetenv("BAILIFF_TEST_HUB_TOKEN")
	seedAuditLog(t, 1)
	cfg := hubTestConfig("http://127.0.0.1:1") // never dialed: token check comes first
	if _, err := syncToHub(cfg, time.Second); err == nil {
		t.Fatal("empty auth env must refuse the push")
	}
}

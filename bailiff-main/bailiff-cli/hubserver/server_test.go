package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/audit"
	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/evidence"
	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/hubwire"
)

// makeChain builds a valid n-entry chain the way the CLI writes one: entry 1
// is a session_start (so fleet aggregation has posture and identity to work
// with), the rest clean reviews. Returns raw lines and the head hash.
func makeChain(t *testing.T, n int) ([]string, string) {
	t.Helper()
	prev := audit.GenesisPrevHash
	var lines []string
	for i := 1; i <= n; i++ {
		entry := audit.Entry{Seq: i, Time: fmt.Sprintf("2026-08-05T00:00:%02dZ", i), PrevHash: prev,
			Kind: "review", Result: "clean", Verdict: "CLEAN"}
		if i == 1 {
			entry = audit.Entry{Seq: 1, Time: "2026-08-05T00:00:01Z", PrevHash: prev,
				Kind: "session_start", User: "Ada <ada@example.mil>", Agent: "claude",
				EgressMode: "enforce", JudgeBackend: "bedrock", Fips140: "on (Go Cryptographic Module v1.0.0, CMVP #5247)"}
		}
		line, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		prev = audit.SHA256Hex(line)
		lines = append(lines, string(line))
	}
	return lines, prev
}

func newTestServer(t *testing.T, token string) (*httptest.Server, *server) {
	t.Helper()
	srv := &server{store: &store{dataDir: t.TempDir()}, token: token}
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)
	return ts, srv
}

// push POSTs a batch and decodes the response.
func push(t *testing.T, url, token string, req hubwire.PushRequest) (int, hubwire.PushResponse) {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	httpReq, err := http.NewRequest(http.MethodPost, url+hubwire.PushPath, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var decoded hubwire.PushResponse
	_ = json.NewDecoder(resp.Body).Decode(&decoded)
	return resp.StatusCode, decoded
}

func getJSON(t *testing.T, url string, into any) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %s", url, resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(into); err != nil {
		t.Fatal(err)
	}
}

func TestPushVerifyAndViews(t *testing.T) {
	ts, _ := newTestServer(t, "tok")
	lines, head := makeChain(t, 3)

	status, resp := push(t, ts.URL, "tok", hubwire.PushRequest{
		Project: "Asset Tracker", Mode: hubwire.ModeFull, FromSeq: 1, Lines: lines, HeadHash: head})
	if status != http.StatusOK || resp.LastSeq != 3 {
		t.Fatalf("push: status %d, resp %+v", status, resp)
	}

	var fleetView struct {
		Projects []fleetProject `json:"projects"`
	}
	getJSON(t, ts.URL+"/api/v1/fleet", &fleetView)
	if len(fleetView.Projects) != 1 {
		t.Fatalf("want 1 project, got %+v", fleetView.Projects)
	}
	p := fleetView.Projects[0]
	if p.Project != "Asset Tracker" || p.Slug != "asset-tracker" || p.LastSeq != 3 ||
		!p.ChainIntact || p.Anchors != 1 || p.Sessions != 1 || p.Engineers != 1 ||
		p.EgressMode != "enforce" || p.HeadHash != head {
		t.Fatalf("bad fleet row: %+v", p)
	}

	var project struct {
		Project string `json:"project"`
		Audit   struct {
			ChainIntact  bool `json:"chain_intact"`
			TotalEntries int  `json:"total_entries"`
		} `json:"audit"`
		Team []struct {
			User string `json:"user"`
		} `json:"team"`
		Hub struct {
			Anchors int    `json:"anchors"`
			Mode    string `json:"mode"`
		} `json:"hub"`
	}
	getJSON(t, ts.URL+"/api/v1/project/asset-tracker", &project)
	if project.Project != "Asset Tracker" || !project.Audit.ChainIntact ||
		project.Audit.TotalEntries != 3 || len(project.Team) != 1 ||
		project.Team[0].User != "Ada <ada@example.mil>" || project.Hub.Anchors != 1 {
		t.Fatalf("bad project view: %+v", project)
	}
}

func TestEvidenceExport(t *testing.T) {
	ts, _ := newTestServer(t, "tok")
	lines, head := makeChain(t, 3)
	if status, _ := push(t, ts.URL, "tok", hubwire.PushRequest{
		Project: "Asset Tracker", Mode: hubwire.ModeFull, FromSeq: 1, Lines: lines, HeadHash: head}); status != http.StatusOK {
		t.Fatalf("push failed: %d", status)
	}

	resp, err := http.Get(ts.URL + "/api/v1/project/asset-tracker/evidence")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("evidence: %s", resp.Status)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "bailiff-evidence-asset-tracker-") {
		t.Fatalf("evidence must download as an attachment, got %q", cd)
	}
	var bundle evidence.Bundle
	if err := json.NewDecoder(resp.Body).Decode(&bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Project != "Asset Tracker" || !bundle.Chain.Verified || bundle.Chain.HeadHash != head {
		t.Fatalf("bad bundle chain: %+v", bundle.Chain)
	}
	// the bundled lines must be the stored bytes, not a re-serialization —
	// that is what keeps the export verifiable off-hub
	if len(bundle.AuditLog) != 3 || bundle.AuditLog[0] != lines[0] {
		t.Fatalf("audit_log must embed stored lines verbatim")
	}
	if len(bundle.Anchors) != 1 || bundle.Anchors[0].HeadHash != head {
		t.Fatalf("bundle must carry the server's anchor records: %+v", bundle.Anchors)
	}
	if bundle.Summary.Sessions != 1 || bundle.Summary.ReviewsClean != 2 {
		t.Fatalf("bad bundle summary: %+v", bundle.Summary)
	}

	if resp, err := http.Get(ts.URL + "/api/v1/project/nope/evidence"); err == nil {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("unknown project must 404, got %s", resp.Status)
		}
	}
}

func TestPushRejectsTamperedChain(t *testing.T) {
	ts, _ := newTestServer(t, "tok")
	lines, head := makeChain(t, 3)
	lines[1] = `{"seq":2,"kind":"review","result":"clean","prev_hash":"doctored"}`

	status, _ := push(t, ts.URL, "tok", hubwire.PushRequest{
		Project: "p", Mode: hubwire.ModeFull, FromSeq: 1, Lines: lines, HeadHash: head})
	if status != http.StatusBadRequest {
		t.Fatalf("tampered chain must be rejected, got %d", status)
	}
	// and nothing landed on disk
	var fleetView struct {
		Projects []fleetProject `json:"projects"`
	}
	getJSON(t, ts.URL+"/api/v1/fleet", &fleetView)
	if len(fleetView.Projects) != 0 {
		t.Fatalf("rejected push must store nothing, got %+v", fleetView.Projects)
	}
}

func TestPushRejectsHeadHashMismatch(t *testing.T) {
	ts, _ := newTestServer(t, "tok")
	lines, _ := makeChain(t, 2)
	status, _ := push(t, ts.URL, "tok", hubwire.PushRequest{
		Project: "p", Mode: hubwire.ModeFull, FromSeq: 1, Lines: lines, HeadHash: "not-the-head"})
	if status != http.StatusBadRequest {
		t.Fatalf("claimed head must match the pushed chain, got %d", status)
	}
}

func TestPushCursorConflictAndResume(t *testing.T) {
	ts, _ := newTestServer(t, "tok")
	lines, head := makeChain(t, 4)
	twoHead := audit.SHA256Hex([]byte(lines[1]))

	if status, _ := push(t, ts.URL, "tok", hubwire.PushRequest{
		Project: "p", Mode: hubwire.ModeFull, FromSeq: 1, Lines: lines[:2], HeadHash: twoHead}); status != http.StatusOK {
		t.Fatalf("seed push failed: %d", status)
	}
	// a client with a lost cursor starts over: conflict names the resync point
	status, resp := push(t, ts.URL, "tok", hubwire.PushRequest{
		Project: "p", Mode: hubwire.ModeFull, FromSeq: 1, Lines: lines, HeadHash: head})
	if status != http.StatusConflict || resp.LastSeq != 2 {
		t.Fatalf("want 409 with last_seq 2, got %d %+v", status, resp)
	}
	// resumed push chains onto the stored head
	status, resp = push(t, ts.URL, "tok", hubwire.PushRequest{
		Project: "p", Mode: hubwire.ModeFull, FromSeq: 3, Lines: lines[2:], HeadHash: head})
	if status != http.StatusOK || resp.LastSeq != 4 {
		t.Fatalf("resumed push: %d %+v", status, resp)
	}
}

func TestPushAuth(t *testing.T) {
	ts, _ := newTestServer(t, "tok")
	lines, head := makeChain(t, 1)
	req := hubwire.PushRequest{Project: "p", Mode: hubwire.ModeFull, FromSeq: 1, Lines: lines, HeadHash: head}
	if status, _ := push(t, ts.URL, "", req); status != http.StatusUnauthorized {
		t.Fatalf("missing token must 401, got %d", status)
	}
	if status, _ := push(t, ts.URL, "wrong", req); status != http.StatusUnauthorized {
		t.Fatalf("wrong token must 401, got %d", status)
	}
}

func TestPushMetadataModeStoresUnverified(t *testing.T) {
	ts, _ := newTestServer(t, "tok")
	// redacted re-serializations: hashes no longer bind, seq still must
	lines := []string{
		`{"seq":1,"time":"t1","kind":"session_start","prev_hash":"x","user":"Ada"}`,
		`{"seq":2,"time":"t2","kind":"review","prev_hash":"y","result":"violations_blocked"}`,
	}
	status, resp := push(t, ts.URL, "tok", hubwire.PushRequest{
		Project: "p", Mode: hubwire.ModeMetadata, FromSeq: 1, Lines: lines, HeadHash: "claimed-head"})
	if status != http.StatusOK || resp.LastSeq != 2 {
		t.Fatalf("metadata push: %d %+v", status, resp)
	}
	var fleetView struct {
		Projects []fleetProject `json:"projects"`
	}
	getJSON(t, ts.URL+"/api/v1/fleet", &fleetView)
	p := fleetView.Projects[0]
	if p.ChainIntact || p.Mode != hubwire.ModeMetadata || p.LastSeq != 2 || p.Sessions != 1 {
		t.Fatalf("metadata trail must aggregate but stay unverified: %+v", p)
	}
}

func TestPushRejectsSlugCollisionAndModeChange(t *testing.T) {
	ts, _ := newTestServer(t, "tok")
	lines, head := makeChain(t, 1)
	if status, _ := push(t, ts.URL, "tok", hubwire.PushRequest{
		Project: "My App", Mode: hubwire.ModeFull, FromSeq: 1, Lines: lines, HeadHash: head}); status != http.StatusOK {
		t.Fatal("seed push failed")
	}
	// distinct name, same slug: must refuse rather than merge trails
	if status, _ := push(t, ts.URL, "tok", hubwire.PushRequest{
		Project: "my.app", Mode: hubwire.ModeFull, FromSeq: 2, Lines: lines, HeadHash: head}); status != http.StatusBadRequest {
		t.Fatalf("slug collision must 400, got %d", status)
	}
	// same project switching modes mid-trail: must refuse
	if status, _ := push(t, ts.URL, "tok", hubwire.PushRequest{
		Project: "My App", Mode: hubwire.ModeMetadata, FromSeq: 2, Lines: lines, HeadHash: head}); status != http.StatusBadRequest {
		t.Fatalf("mode change must 400, got %d", status)
	}
}

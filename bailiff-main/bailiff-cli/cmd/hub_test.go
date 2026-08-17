package cmd

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// seedProject fills a fresh working directory with a memory file and an audit
// trail covering two engineers, the way real sessions would have written them.
func seedProject(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	memory := `{"personal":[],"team":["no panics"],"codebase":["handlers in handlers/"],"architectural":[]}`
	if err := os.WriteFile("memory.json", []byte(memory), 0o644); err != nil {
		t.Fatal(err)
	}

	appendAudit(auditEntry{Kind: "session_start", Agent: "claude", User: "Ada <ada@example.mil>"})
	appendAudit(auditEntry{Kind: "edit", File: "main.go"})
	appendAudit(auditEntry{Kind: "review", Files: []string{"main.go"}, Result: "violations_blocked"})
	appendAudit(auditEntry{Kind: "review", Files: []string{"main.go"}, Result: "clean"})
	appendAudit(auditEntry{Kind: "session_start", Agent: "gemini", User: "Grace <grace@example.mil>"})
	appendAudit(auditEntry{Kind: "edit", File: "handlers/login.go"})
	appendAudit(auditEntry{Kind: "edit", File: "handlers/logout.go"})
	appendAudit(auditEntry{Kind: "review", Files: []string{"handlers/login.go"}, Result: "error"})
	appendAudit(auditEntry{Kind: "session_start", Agent: "claude", User: "Ada <ada@example.mil>"})
}

func TestHubStateAggregation(t *testing.T) {
	seedProject(t)
	state := buildHubState()

	if !state.Audit.ChainIntact {
		t.Fatalf("expected intact chain, got: %s", state.Audit.ChainError)
	}
	if state.Audit.TotalEntries != 9 || len(state.Audit.Entries) != 9 {
		t.Fatalf("expected 9 entries, got total=%d len=%d", state.Audit.TotalEntries, len(state.Audit.Entries))
	}
	if !state.Memory.Present || state.Memory.FactCount != 2 {
		t.Fatalf("expected 2 memory facts, got %+v", state.Memory)
	}

	if len(state.Team) != 2 {
		t.Fatalf("expected 2 engineers, got %+v", state.Team)
	}
	// Ada started the most recent session, so she sorts first
	ada, grace := state.Team[0], state.Team[1]
	if ada.User != "Ada <ada@example.mil>" || grace.User != "Grace <grace@example.mil>" {
		t.Fatalf("unexpected team order: %+v", state.Team)
	}
	if ada.Sessions != 2 || ada.Edits != 1 || ada.ReviewsClean != 1 || ada.ReviewsBlocked != 1 {
		t.Fatalf("bad aggregation for ada: %+v", ada)
	}
	if grace.Sessions != 1 || grace.Edits != 2 || grace.ReviewsFailOpen != 1 {
		t.Fatalf("bad aggregation for grace: %+v", grace)
	}
	if len(ada.Agents) != 1 || ada.Agents[0] != "claude" || grace.Agents[0] != "gemini" {
		t.Fatalf("bad agent attribution: ada=%v grace=%v", ada.Agents, grace.Agents)
	}
}

func TestHubStateBrokenChain(t *testing.T) {
	seedProject(t)
	raw, err := os.ReadFile(auditLogFile)
	if err != nil {
		t.Fatal(err)
	}
	tampered := []byte(string(raw[:20]) + "X" + string(raw[21:]))
	if err := os.WriteFile(auditLogFile, tampered, 0o644); err != nil {
		t.Fatal(err)
	}

	state := buildHubState()
	if state.Audit.ChainIntact || state.Audit.ChainError == "" {
		t.Fatalf("tampered log must report a broken chain, got %+v", state.Audit)
	}
}

func TestHubStateEmptyProject(t *testing.T) {
	t.Chdir(t.TempDir())
	state := buildHubState()
	if !state.Audit.ChainIntact || state.Audit.TotalEntries != 0 {
		t.Fatalf("missing log must read as empty and intact, got %+v", state.Audit)
	}
	if state.Memory.Present || len(state.Team) != 0 {
		t.Fatalf("expected empty state, got %+v", state)
	}
	// a fresh project must serialize collections as [], never null — a null
	// froze the hub page permanently when opened before the first session
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{`"entries":null`, `"violations":null`, `"team":null`} {
		if strings.Contains(string(raw), banned) {
			t.Fatalf("empty state leaks %s:\n%s", banned, raw)
		}
	}
}

func TestHubAPIEndpoint(t *testing.T) {
	seedProject(t)
	rec := httptest.NewRecorder()
	hubAPI(rec, httptest.NewRequest("GET", "/api/hub", nil))

	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("wrong content type: %s", ct)
	}
	var state hubState
	if err := json.Unmarshal(rec.Body.Bytes(), &state); err != nil {
		t.Fatalf("payload is not valid JSON: %v", err)
	}
	if state.Project == "" || len(state.Team) != 2 {
		t.Fatalf("unexpected payload: %+v", state)
	}
}

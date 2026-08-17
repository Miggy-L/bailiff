package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/audit"
	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/evidence"
	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/fleet"
	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/hubwire"
)

// server holds the hub's runtime wiring: storage and the push token. An
// empty token means push auth is disabled (--no-auth); read endpoints are
// always unauthenticated at the binary level — access control for viewers
// belongs to the fronting proxy (an internal ALB with OIDC, the enclave's
// SSO), which is the deployment's job, not this binary's.
type server struct {
	store *store
	token string
}

// maxPushBody bounds one push request; far above any real batch, low enough
// that a misbehaving client cannot balloon memory.
const maxPushBody = 32 << 20

// handlePush is the ingest endpoint: authenticate, validate against the
// stored trail, append, anchor.
func (s *server) handlePush(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeJSON(w, http.StatusUnauthorized, hubwire.PushResponse{Error: "missing or invalid push token"})
		return
	}
	var req hubwire.PushRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPushBody)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, hubwire.PushResponse{Error: "malformed push request: " + err.Error()})
		return
	}
	switch {
	case strings.TrimSpace(req.Project) == "":
		writeJSON(w, http.StatusBadRequest, hubwire.PushResponse{Error: "push carries no project name"})
		return
	case req.Mode != hubwire.ModeFull && req.Mode != hubwire.ModeMetadata:
		writeJSON(w, http.StatusBadRequest, hubwire.PushResponse{Error: "unknown push mode " + req.Mode})
		return
	case len(req.Lines) == 0 || req.FromSeq < 1:
		writeJSON(w, http.StatusBadRequest, hubwire.PushResponse{Error: "push carries no lines"})
		return
	}

	lastSeq, err := s.store.appendPush(req)
	if err != nil {
		if pe, ok := errors.AsType[*pushError](err); ok {
			writeJSON(w, pe.status, hubwire.PushResponse{LastSeq: pe.lastSeq, Error: pe.msg})
			return
		}
		writeJSON(w, http.StatusInternalServerError, hubwire.PushResponse{Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, hubwire.PushResponse{LastSeq: lastSeq})
}

// authorized checks the push token; constant-time so the comparison leaks
// nothing about the token.
func (s *server) authorized(r *http.Request) bool {
	if s.token == "" {
		return true
	}
	presented, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(presented), []byte(s.token)) == 1
}

// fleetProject is one row of the fleet view: a project's trail status and
// the summary numbers a compliance one-pager needs. Everything is derived
// from the stored entries on request, the same way the local hub derives its
// page from disk.
type fleetProject struct {
	Project      string   `json:"project"`
	Slug         string   `json:"slug"`
	Mode         string   `json:"mode"`
	LastSeq      int      `json:"last_seq"`
	HeadHash     string   `json:"head_hash"`
	ChainIntact  bool     `json:"chain_intact"` // full mode: stored log re-walks cleanly; always false for metadata trails
	ChainError   string   `json:"chain_error,omitempty"`
	LastSync     string   `json:"last_sync"`
	Anchors      int      `json:"anchors"`
	Sessions     int      `json:"sessions"`
	Engineers    int      `json:"engineers"`
	Agents       []string `json:"agents"`
	EgressMode   string   `json:"egress_mode,omitempty"`
	JudgeBackend string   `json:"judge_backend,omitempty"`
	Fips140      string   `json:"fips140,omitempty"`
	CleanReviews int      `json:"clean_reviews"`
	OpenViol     int      `json:"violations_open"`
	TotalViol    int      `json:"violations_total"`
}

// loadEntries parses a project's stored lines. Full-mode trails are
// re-walked so the fleet view attests chain integrity from the stored bytes
// on every request; metadata trails are parsed without chain checks (their
// hashes cannot bind redacted bytes) and stay marked unverified.
func (s *server) loadEntries(slug string, meta projectMeta) (entries []audit.Entry, chainIntact bool, chainErr string) {
	lines := s.store.readLogLines(slug)
	if meta.Mode == hubwire.ModeFull {
		var whole []byte
		for _, line := range lines {
			whole = append(whole, line...)
			whole = append(whole, '\n')
		}
		entries, err := audit.Walk(strings.NewReader(string(whole)))
		if err != nil {
			return entries, false, err.Error()
		}
		return entries, true, ""
	}
	for _, line := range lines {
		var entry audit.Entry
		if json.Unmarshal(line, &entry) == nil {
			entries = append(entries, entry)
		}
	}
	return entries, false, ""
}

// buildFleetProject assembles one fleet row.
func (s *server) buildFleetProject(slug string) fleetProject {
	meta, _ := s.store.readMeta(slug)
	lastSeq, headHash := s.store.storedTail(slug)
	entries, chainIntact, chainErr := s.loadEntries(slug, meta)
	row := fleetProject{
		Project:     meta.Project,
		Slug:        slug,
		Mode:        meta.Mode,
		LastSeq:     lastSeq,
		HeadHash:    headHash,
		ChainIntact: chainIntact,
		ChainError:  chainErr,
		LastSync:    meta.LastSync,
		Anchors:     s.store.countAnchors(slug),
	}
	team := fleet.AggregateTeam(entries)
	row.Engineers = len(team)
	agents := map[string]bool{}
	for _, e := range team {
		row.Sessions += e.Sessions
		row.CleanReviews += e.ReviewsClean
		for _, a := range e.Agents {
			agents[a] = true
		}
	}
	for a := range agents {
		row.Agents = append(row.Agents, a)
	}
	for _, v := range fleet.CollectViolations(entries) {
		row.TotalViol++
		if v.Status != "fixed" {
			row.OpenViol++
		}
	}
	// posture comes from the latest session_start — what the trail itself
	// attests was in force, not anything the hub is told out of band
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].Kind == "session_start" {
			row.EgressMode = entries[i].EgressMode
			row.JudgeBackend = entries[i].JudgeBackend
			row.Fips140 = entries[i].Fips140
			break
		}
	}
	return row
}

// handleFleet serves the fleet overview.
func (s *server) handleFleet(w http.ResponseWriter, _ *http.Request) {
	projects := []fleetProject{}
	for _, slug := range s.store.slugs() {
		projects = append(projects, s.buildFleetProject(slug))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"projects":     projects,
	})
}

// projectAuditCap bounds how many audit entries one project payload carries,
// matching the local hub's cap.
const projectAuditCap = 500

// handleProject serves one project's state in the same shape the local
// `bailiff hub` serves, so the project page renders identically. The memory
// and endpoint-policy sections differ by nature: memory content is not
// replicated to the hub, and posture is derived from session_start entries
// rather than a local config file.
func (s *server) handleProject(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	meta, ok := s.store.readMeta(slug)
	if !ok {
		http.Error(w, "unknown project", http.StatusNotFound)
		return
	}
	entries, chainIntact, chainErr := s.loadEntries(slug, meta)

	policy := map[string]any{}
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].Kind == "session_start" {
			policy = map[string]any{
				"mode":          entries[i].EgressMode,
				"judge_backend": entries[i].JudgeBackend,
				"fips140":       entries[i].Fips140,
				"config_hash":   entries[i].ConfigHash,
			}
			break
		}
	}
	denials := 0
	for _, e := range entries {
		if e.Kind == "egress_denied" {
			denials++
		}
	}
	policy["egress_denials"] = denials

	capped := entries
	if len(capped) > projectAuditCap {
		capped = capped[len(capped)-projectAuditCap:]
	}
	team := fleet.AggregateTeam(entries)
	violations := fleet.CollectViolations(entries)
	if violations == nil {
		violations = []fleet.Violation{}
	}
	lastSeq, headHash := s.store.storedTail(slug)
	writeJSON(w, http.StatusOK, map[string]any{
		"project":      meta.Project,
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"memory":       map[string]any{"present": false, "embeddings": "not replicated to the hub", "fact_count": 0},
		"audit": map[string]any{
			"chain_intact":  chainIntact,
			"chain_error":   chainErr,
			"total_entries": len(entries),
			"entries":       capped,
		},
		"team":            team,
		"violations":      violations,
		"endpoint_policy": policy,
		"hub": map[string]any{
			"mode":      meta.Mode,
			"last_sync": meta.LastSync,
			"anchors":   s.store.countAnchors(slug),
			"last_seq":  lastSeq,
			"head_hash": headHash,
		},
	})
}

// handleEvidence serves a project's evidence bundle as a download: the
// stored lines verbatim, chain-verified at export time, with the server's
// anchor records — the export a compliance officer files, self-contained and
// re-verifiable without access to this hub.
func (s *server) handleEvidence(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	meta, ok := s.store.readMeta(slug)
	if !ok {
		http.Error(w, "unknown project", http.StatusNotFound)
		return
	}
	evidence.Send(w, evidence.Build(evidence.Params{
		Project:     meta.Project,
		GeneratedBy: "bailiff-hub server",
		Mode:        meta.Mode,
		Lines:       s.store.readLogLines(slug),
		Anchors:     s.store.readAnchors(slug),
	}))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

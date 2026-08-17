package cmd

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/evidence"
	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/fleet"
	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/hubwire"
	"github.com/spf13/cobra"
)

// webuiFS embeds the hub's static frontend so `bailiff hub` stays a single
// binary with no separate build step or asset directory to distribute.
//
//go:embed webui
var webuiFS embed.FS

// hubAuditEntryCap bounds how many audit entries one hub payload carries, so
// the page stays light against long-lived logs. TotalEntries tells the UI
// when older entries were left out.
const hubAuditEntryCap = 500

// hubState is the full payload the hub UI renders: the memory set in force,
// the audit trail with its chain status, and per-engineer session activity.
// It is assembled fresh from the project files on every request, so the page
// always shows what is on disk right now.
type hubState struct {
	Project        string            `json:"project"`
	GeneratedAt    string            `json:"generated_at"`
	Memory         hubMemory         `json:"memory"`
	Audit          hubAudit          `json:"audit"`
	Team           []hubEngineer     `json:"team"`
	Violations     []violation       `json:"violations"`
	EndpointPolicy hubEndpointPolicy `json:"endpoint_policy"`
}

// hubEndpointPolicy summarizes the egress posture for auditors: the mode and
// allow list in force, which judge backend produces verdicts, how many dials
// bailiff's own client has refused, and the config hash an auditor can
// reproduce with sha256sum. Hosts and names only — env values never leave the
// config file.
type hubEndpointPolicy struct {
	Mode          string   `json:"mode"`
	ConfigHash    string   `json:"config_hash,omitempty"`
	JudgeBackend  string   `json:"judge_backend"`
	AllowHosts    []string `json:"allow_hosts,omitempty"`
	EgressDenials int      `json:"egress_denials"`
	ConfigError   string   `json:"config_error,omitempty"`
	Fips140       string   `json:"fips140"`
}

type hubMemory struct {
	Present    bool                `json:"present"`
	SetHash    string              `json:"set_hash,omitempty"`
	Embeddings string              `json:"embeddings"` // human-readable sync status
	FactCount  int                 `json:"fact_count"`
	Categories []hubMemoryCategory `json:"categories,omitempty"`
}

type hubMemoryCategory struct {
	Name  string   `json:"name"`
	Facts []string `json:"facts"`
}

type hubAudit struct {
	ChainIntact  bool         `json:"chain_intact"`
	ChainError   string       `json:"chain_error,omitempty"`
	TotalEntries int          `json:"total_entries"`
	Entries      []auditEntry `json:"entries"` // most recent last, capped
}

// hubEngineer aggregates one engineer's supervised activity from the audit
// log — the shared fleet.Engineer, aliased so the local hub and the hosted
// hub server compute identical numbers from identical entries.
type hubEngineer = fleet.Engineer

// embeddingsStatus reports whether memory_embeddings.json reflects the
// current memory.json, using the same modification-time rule as
// ensureEmbeddings.
func embeddingsStatus() string {
	memoryInfo, err := os.Stat("memory.json")
	if err != nil {
		return "no memory.json"
	}
	embeddingsInfo, err := os.Stat("memory_embeddings.json")
	if err != nil {
		return "not embedded (run 'bailiff embed')"
	}
	if embeddingsInfo.ModTime().Before(memoryInfo.ModTime()) {
		return "stale (memory.json changed since last embed)"
	}
	return "in sync"
}

// buildHubState assembles the hub payload from the project files in the
// current directory.
func buildHubState() hubState {
	state := hubState{
		Project:     filepath.Base(mustWorkingDir()),
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	}

	state.Memory.Embeddings = embeddingsStatus()
	if raw, err := os.ReadFile("memory.json"); err == nil {
		var memory map[string][]string
		if json.Unmarshal(raw, &memory) == nil {
			state.Memory.Present = true
			state.Memory.SetHash = sha256Hex(raw)
			for _, category := range memoryCategories {
				state.Memory.Categories = append(state.Memory.Categories,
					hubMemoryCategory{Name: category, Facts: memory[category]})
				state.Memory.FactCount += len(memory[category])
			}
		}
	}

	entries, chainErr := readHubAuditEntries()
	state.Audit.ChainIntact = chainErr == nil
	if chainErr != nil {
		state.Audit.ChainError = chainErr.Error()
	}
	state.Audit.TotalEntries = len(entries)
	state.Audit.Entries = entries
	if len(entries) > hubAuditEntryCap {
		state.Audit.Entries = entries[len(entries)-hubAuditEntryCap:]
	}

	state.Team = aggregateTeam(entries)
	state.Violations = collectViolations(entries)
	state.EndpointPolicy = buildEndpointPolicy(entries)

	// empty states marshal as [] rather than null — a fresh project (no
	// audit log yet) must not feed the UI nulls
	if state.Audit.Entries == nil {
		state.Audit.Entries = []auditEntry{}
	}
	if state.Violations == nil {
		state.Violations = []violation{}
	}
	return state
}

// buildEndpointPolicy reads the current endpoint policy for the hub. A config
// that fails to load is itself a finding worth showing (that same failure is
// refusing sessions and judge calls right now), so the error is surfaced
// rather than rendered as "no policy".
func buildEndpointPolicy(entries []auditEntry) hubEndpointPolicy {
	policy := hubEndpointPolicy{Mode: egressModeOff, JudgeBackend: judgeBackendAgent, Fips140: fipsStatus()}
	cfg, err := loadConfig()
	if err != nil {
		policy.ConfigError = err.Error()
	} else {
		if cfg.Egress.Mode != "" {
			policy.Mode = cfg.Egress.Mode
		}
		policy.ConfigHash = cfg.hash()
		policy.JudgeBackend = cfg.Judge.name()
		policy.AllowHosts = cfg.Egress.Allow
	}
	for _, entry := range entries {
		if entry.Kind == "egress_denied" {
			policy.EgressDenials++
		}
	}
	return policy
}

// readHubAuditEntries loads the audit log for the hub: a missing log is an
// empty (trivially intact) trail, not an error.
func readHubAuditEntries() ([]auditEntry, error) {
	logFile, err := os.Open(auditLogFile)
	if err != nil {
		return nil, nil
	}
	defer logFile.Close()
	return walkAuditLog(logFile)
}

// aggregateTeam folds the audit trail into per-engineer activity, most
// recently active first.
func aggregateTeam(entries []auditEntry) []hubEngineer {
	return fleet.AggregateTeam(entries)
}

// hubAPI is the hub's state API endpoint: the full state as JSON.
func hubAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store") // always reflect the files on disk
	if err := json.NewEncoder(w).Encode(buildHubState()); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// hubEvidence serves this project's evidence bundle as a download: the local
// audit log verbatim, chain-verified at export time. The local log is always
// full-fidelity, so the export always verifies or names its break; it carries
// no anchors — external witnessing is the hosted hub's contribution.
func hubEvidence(w http.ResponseWriter, r *http.Request) {
	evidence.Send(w, evidence.Build(evidence.Params{
		Project:     filepath.Base(mustWorkingDir()),
		GeneratedBy: "bailiff hub (local)",
		Mode:        hubwire.ModeFull,
		Lines:       auditLogLines(),
	}))
}

// runHub serves the hub UI and its API on addr until interrupted.
func runHub(addr string) error {
	ui, err := fs.Sub(webuiFS, "webui")
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServerFS(ui))
	mux.HandleFunc("/api/hub", hubAPI)
	mux.HandleFunc("/api/evidence", hubEvidence)
	fmt.Printf("Bailiff hub serving %s at http://%s\n", filepath.Base(mustWorkingDir()), addr)
	return http.ListenAndServe(addr, mux)
}

// mustWorkingDir names the project the hub is serving; "." only if the
// working directory is unresolvable.
func mustWorkingDir() string {
	dir, err := os.Getwd()
	if err != nil {
		return "."
	}
	return dir
}

// hubAddr holds the value of the --addr flag. The default binds loopback
// only: the hub exposes team activity and audit contents, so serving beyond
// the engineer's own machine is an explicit choice.
var hubAddr string

// hubCmd serves the central hub webapp over the current project directory.
var hubCmd = &cobra.Command{
	Use:   "hub",
	Short: "Serve the local web hub: team activity, memories, and the audit trail",
	RunE: func(cmd *cobra.Command, args []string) error {
		return runHub(hubAddr)
	},
}

func init() {
	hubCmd.Flags().StringVar(&hubAddr, "addr", "127.0.0.1:8420", "address to serve the hub on")
	rootCmd.AddCommand(hubCmd)
}

package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/hubwire"
	"github.com/spf13/cobra"
)

// hubConfig is the "hub" section of the config file: where (and whether) this
// project's audit trail replicates to a hosted hub. The hub is just another
// allow-listed endpoint — pushes go through egressHTTPClient, so the same
// dialer that binds judge calls binds hub sync, and an enforcing egress mode
// must name the hub host or sessions refuse to launch. AuthEnv names the
// environment variable holding the push token — the name, never the value,
// consistent with the rule that credentials never enter the config-derived
// audit surface.
//
//	{
//	  "hub": {
//	    "url": "https://bailiff-hub.corp.internal",
//	    "auth_env": "BAILIFF_HUB_TOKEN",
//	    "mode": "full",
//	    "project": "asset-tracker"
//	  }
//	}
type hubConfig struct {
	URL     string `json:"url"`
	AuthEnv string `json:"auth_env"`
	Mode    string `json:"mode"`    // "" (= full) | "full" | "metadata"
	Project string `json:"project"` // defaults to the project directory's name
}

// enabled reports whether hub sync is configured at all.
func (h hubConfig) enabled() bool {
	return h.URL != ""
}

// validate rejects a garbled hub section at config load time, so a policy
// typo fails the session rather than degrading into no replication. A hub
// section with settings but no url is a mistake worth refusing loudly, and
// the hub endpoint must satisfy the egress policy like every other endpoint.
func (h hubConfig) validate(egress egressConfig) error {
	if !h.enabled() {
		if h.AuthEnv != "" || h.Mode != "" || h.Project != "" {
			return fmt.Errorf(`the "hub" section sets fields but no "url" — set the hub url or remove the section`)
		}
		return nil
	}
	host, ok := urlHost(h.URL)
	if !ok {
		return fmt.Errorf("hub url %q is not an http(s) URL", h.URL)
	}
	if err := egress.checkEndpoint("hub url host", host); err != nil {
		return err
	}
	switch h.Mode {
	case "", hubwire.ModeFull, hubwire.ModeMetadata:
		return nil
	default:
		return fmt.Errorf(`unknown hub mode %q (want "full" or "metadata")`, h.Mode)
	}
}

// mode normalizes the push mode for the wire.
func (h hubConfig) mode() string {
	if h.Mode == "" {
		return hubwire.ModeFull
	}
	return h.Mode
}

// projectName is the identity this trail pushes under: the configured name,
// or the project directory's basename.
func (h hubConfig) projectName() string {
	if h.Project != "" {
		return h.Project
	}
	return filepath.Base(mustWorkingDir())
}

// hubSyncStateFile is the client's push cursor: how many lines the hub has
// acknowledged, and for which hub URL — a changed URL restarts the push from
// the beginning rather than resuming a cursor that belongs to another hub.
const hubSyncStateFile = ".bailiff/hub-sync-state.json"

type hubSyncState struct {
	URL     string `json:"url"`
	LastSeq int    `json:"last_seq"`
}

func readHubSyncState(url string) int {
	raw, err := os.ReadFile(hubSyncStateFile)
	if err != nil {
		return 0
	}
	var state hubSyncState
	if json.Unmarshal(raw, &state) != nil || state.URL != url {
		return 0
	}
	return state.LastSeq
}

func writeHubSyncState(url string, lastSeq int) {
	raw, err := json.Marshal(hubSyncState{URL: url, LastSeq: lastSeq})
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(hubSyncStateFile), 0o755); err != nil {
		return
	}
	_ = os.WriteFile(hubSyncStateFile, raw, 0o644)
}

// redactLine re-serializes one audit line with the code-bearing fields
// (query, verdict, rules, detail) blanked, for metadata-mode pushes where
// source fragments must not leave the project boundary. Re-serialization
// necessarily breaks byte-level chain verification server-side — the honest
// cost of redaction, which the server records as an unverified trail.
func redactLine(line []byte) ([]byte, error) {
	var entry auditEntry
	if err := json.Unmarshal(line, &entry); err != nil {
		return nil, err
	}
	entry.Query, entry.Verdict, entry.Detail, entry.Rules = "", "", "", nil
	return json.Marshal(entry)
}

// auditLogLines reads the local audit log as raw lines in seq order. The
// chain invariant (verified by `audit verify` and re-verified by the hub on
// ingest) is that line N carries seq N, so the push cursor indexes this
// slice directly.
func auditLogLines() [][]byte {
	raw, err := os.ReadFile(auditLogFile)
	if err != nil {
		return nil
	}
	var lines [][]byte
	for line := range bytes.SplitSeq(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) > 0 {
			lines = append(lines, line)
		}
	}
	return lines
}

// hubSyncAutoTimeout bounds the sync calls made from session start and turn
// end: a healthy in-boundary hub answers in milliseconds, and an unreachable
// one must cost seconds, not minutes, on paths an engineer is waiting on.
const hubSyncAutoTimeout = 5 * time.Second

// syncToHub pushes the audit lines the hub has not yet acknowledged and
// returns how many were pushed. One 409 conflict is retried after adopting
// the server's cursor — covering a lost state file or a first push to a hub
// that already holds this trail — but a server that claims MORE entries than
// the local log holds is a hard error: either the local log was rewritten or
// two repos are pushing under one project name, and both need a human.
func syncToHub(cfg *bailiffConfig, timeout time.Duration) (int, error) {
	hub := cfg.Hub
	lines := auditLogLines()
	if len(lines) == 0 {
		return 0, nil
	}
	headHash := sha256Hex(lines[len(lines)-1])

	client := egressHTTPClient(cfg.Egress, "hub")
	client.Timeout = timeout

	fromSeq := readHubSyncState(hub.URL) + 1
	for attempt := 0; ; attempt++ {
		if fromSeq > len(lines) {
			return 0, nil // hub already has everything
		}
		resp, err := pushToHub(client, hub, fromSeq, lines[fromSeq-1:], headHash)
		switch {
		case err != nil:
			return 0, err
		case resp.conflict:
			if resp.LastSeq >= len(lines) {
				return 0, fmt.Errorf("hub already holds %d entries for project %q but the local log has %d — local log rewritten, or two repos pushing under one project name", resp.LastSeq, hub.projectName(), len(lines))
			}
			if attempt > 0 {
				return 0, fmt.Errorf("hub cursor conflict persists after resync (server at seq %d)", resp.LastSeq)
			}
			fromSeq = resp.LastSeq + 1
		default:
			pushed := len(lines) - fromSeq + 1
			writeHubSyncState(hub.URL, resp.LastSeq)
			return pushed, nil
		}
	}
}

// hubPushResult is pushToHub's decoded outcome; conflict marks a 409.
type hubPushResult struct {
	hubwire.PushResponse
	conflict bool
}

// pushToHub sends one batch. Lines are redacted first in metadata mode.
func pushToHub(client *http.Client, hub hubConfig, fromSeq int, lines [][]byte, headHash string) (hubPushResult, error) {
	req := hubwire.PushRequest{
		Project:  hub.projectName(),
		Mode:     hub.mode(),
		FromSeq:  fromSeq,
		HeadHash: headHash,
	}
	for _, line := range lines {
		if hub.mode() == hubwire.ModeMetadata {
			redacted, err := redactLine(line)
			if err != nil {
				return hubPushResult{}, fmt.Errorf("cannot redact audit line for metadata push: %w", err)
			}
			line = redacted
		}
		req.Lines = append(req.Lines, string(line))
	}
	body, err := json.Marshal(req)
	if err != nil {
		return hubPushResult{}, err
	}
	httpReq, err := http.NewRequest(http.MethodPost, strings.TrimRight(hub.URL, "/")+hubwire.PushPath, bytes.NewReader(body))
	if err != nil {
		return hubPushResult{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if hub.AuthEnv != "" {
		token := os.Getenv(hub.AuthEnv)
		if token == "" {
			return hubPushResult{}, fmt.Errorf("hub auth_env names %s, which is unset or empty", hub.AuthEnv)
		}
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}
	httpResp, err := client.Do(httpReq)
	if err != nil {
		return hubPushResult{}, fmt.Errorf("hub push failed: %w", err)
	}
	defer httpResp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))
	if err != nil {
		return hubPushResult{}, fmt.Errorf("hub push failed: %w", err)
	}
	var resp hubwire.PushResponse
	_ = json.Unmarshal(raw, &resp)
	switch httpResp.StatusCode {
	case http.StatusOK:
		return hubPushResult{PushResponse: resp}, nil
	case http.StatusConflict:
		return hubPushResult{PushResponse: resp, conflict: true}, nil
	default:
		detail := resp.Error
		if detail == "" {
			detail = strings.TrimSpace(string(raw))
			if len(detail) > 300 {
				detail = detail[:300] + "..."
			}
		}
		return hubPushResult{}, fmt.Errorf("hub push failed: %s: %s", httpResp.Status, detail)
	}
}

// autoHubSync is the best-effort sync run at session start and turn end.
// Sync failures never disturb the session (the local log is the source of
// truth; the hub catches up on the next push), but they are not silent
// either — a hub that stops acknowledging should be noticed, not discovered
// at audit time.
func autoHubSync() {
	cfg, err := loadConfig()
	if err != nil || !cfg.Hub.enabled() {
		return
	}
	if _, err := syncToHub(cfg, hubSyncAutoTimeout); err != nil {
		fmt.Fprintf(os.Stderr, "bailiff: hub sync failed (will retry on next turn): %v\n", err)
	}
}

// hubSyncCmd exposes sync as `bailiff hub sync`, for catching a hub up by
// hand and for surfacing sync errors interactively.
var hubSyncCmd = &cobra.Command{
	Use:          "sync",
	Short:        "Push this project's audit trail to the configured hub",
	SilenceUsage: true, // a refused push is a finding, not a usage error
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		if !cfg.Hub.enabled() {
			return fmt.Errorf(`no hub configured: set the "hub" section in %s`, configFile)
		}
		pushed, err := syncToHub(cfg, 30*time.Second)
		if err != nil {
			return err
		}
		if pushed == 0 {
			fmt.Printf("hub %s is up to date with project %q\n", cfg.Hub.URL, cfg.Hub.projectName())
			return nil
		}
		fmt.Printf("pushed %d audit entries to %s (project %q, mode %s)\n", pushed, cfg.Hub.URL, cfg.Hub.projectName(), cfg.Hub.mode())
		return nil
	},
}

func init() {
	hubCmd.AddCommand(hubSyncCmd)
}

package cmd

import (
	"encoding/json"
	"testing"
)

// Supervised sessions must run with Claude Code's auto-memory off — the
// agent's private memory is a persistent instruction store outside
// memory.json — and the session_start audit entry must claim exactly what
// the settings deliver.
func TestClaudeHookSettingsDisableAutoMemory(t *testing.T) {
	raw, err := claudeAgent{}.HookSettings("/usr/local/bin/bailiff")
	if err != nil {
		t.Fatal(err)
	}
	var settings struct {
		AutoMemoryEnabled *bool             `json:"autoMemoryEnabled"`
		Env               map[string]string `json:"env"`
	}
	if err := json.Unmarshal(raw, &settings); err != nil {
		t.Fatal(err)
	}
	if settings.AutoMemoryEnabled == nil || *settings.AutoMemoryEnabled {
		t.Fatal("autoMemoryEnabled must be explicitly false in session settings")
	}
	if settings.Env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] != "1" {
		t.Fatalf("CLAUDE_CODE_DISABLE_AUTO_MEMORY=1 missing from settings env: %v", settings.Env)
	}
	if got := (claudeAgent{}).MemoryPolicy(); got[:8] != "disabled" {
		t.Fatalf("audit policy must start with 'disabled' only because the settings turn it off, got %q", got)
	}
}

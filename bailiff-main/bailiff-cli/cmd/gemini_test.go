package cmd

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Supervised gemini sessions must block persistent-memory writes: a deny
// policy on write_file/replace targeting ~/.gemini/GEMINI.md, injected via
// policyPaths, with the experimental auto-memory miner pinned off.
func TestGeminiHookSettingsBlockMemoryWrites(t *testing.T) {
	raw, err := geminiAgent{}.HookSettings("/usr/local/bin/bailiff")
	if err != nil {
		t.Fatal(err)
	}
	var settings struct {
		PolicyPaths  []string `json:"policyPaths"`
		Experimental struct {
			AutoMemory *bool `json:"autoMemory"`
		} `json:"experimental"`
		Tools struct {
			Exclude []string `json:"exclude"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &settings); err != nil {
		t.Fatal(err)
	}
	if len(settings.PolicyPaths) != 1 || settings.PolicyPaths[0] != geminiMemoryPolicyFile {
		t.Fatalf("policyPaths must reference the bailiff memory policy, got %v", settings.PolicyPaths)
	}
	if settings.Experimental.AutoMemory == nil || *settings.Experimental.AutoMemory {
		t.Fatal("experimental.autoMemory must be explicitly false")
	}
	if len(settings.Tools.Exclude) != 1 || settings.Tools.Exclude[0] != "save_memory" {
		t.Fatalf("tools.exclude must cover pre-0.44 save_memory, got %v", settings.Tools.Exclude)
	}

	policy, err := os.ReadFile(geminiMemoryPolicyFile)
	if err != nil {
		t.Fatalf("HookSettings must write the policy file: %v", err)
	}
	for _, want := range []string{`decision = "deny"`, "write_file", `GEMINI\\.md`} {
		if !strings.Contains(string(policy), want) {
			t.Fatalf("policy file missing %q:\n%s", want, policy)
		}
	}

	if strings.HasPrefix((geminiAgent{}).MemoryPolicy(), "disabled") {
		t.Fatal("gemini reads cannot be turned off, so the policy string must not claim full disable")
	}
}

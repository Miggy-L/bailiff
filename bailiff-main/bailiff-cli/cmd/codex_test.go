package cmd

import (
	"encoding/json"
	"os"
	"testing"
)

func TestCodexHooksInstallAndCleanup(t *testing.T) {
	agent := codexAgent{}

	t.Run("fresh-workspace", func(t *testing.T) {
		t.Chdir(t.TempDir())
		settings, err := agent.HookSettings("/usr/local/bin/bailiff")
		if err != nil {
			t.Fatal(err)
		}
		if settings != nil {
			t.Fatal("codex must not return injectable settings bytes")
		}
		raw, err := os.ReadFile(codexHooksFile)
		if err != nil {
			t.Fatalf("hooks file not written: %v", err)
		}
		var hooks map[string]map[string]any
		if err := json.Unmarshal(raw, &hooks); err != nil {
			t.Fatal(err)
		}
		for _, event := range []string{"UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"} {
			if hooks["hooks"][event] == nil {
				t.Fatalf("missing %s wiring", event)
			}
		}
		if !codexOwnedHooks(raw) {
			t.Fatal("bailiff must recognize its own hooks file")
		}

		agent.CleanupSession()
		if _, err := os.Stat(codexHooksFile); !os.IsNotExist(err) {
			t.Fatal("hooks file should be removed after cleanup")
		}
	})

	t.Run("preserves-user-hooks", func(t *testing.T) {
		t.Chdir(t.TempDir())
		userHooks := []byte(`{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo hi"}]}]}}`)
		if err := os.MkdirAll(".codex", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(codexHooksFile, userHooks, 0o644); err != nil {
			t.Fatal(err)
		}

		if _, err := agent.HookSettings("/usr/local/bin/bailiff"); err != nil {
			t.Fatal(err)
		}
		if raw, _ := os.ReadFile(codexHooksBackup); string(raw) != string(userHooks) {
			t.Fatal("user hooks were not backed up")
		}

		agent.CleanupSession()
		if raw, _ := os.ReadFile(codexHooksFile); string(raw) != string(userHooks) {
			t.Fatal("user hooks were not restored")
		}
	})
}

func TestCodexParsersAndBlock(t *testing.T) {
	prompt, err := codexAgent{}.ParsePromptHook([]byte(`{"prompt":"add a helper","session_id":"s1"}`))
	if err != nil || prompt != "add a helper" {
		t.Fatalf("got %q, %v", prompt, err)
	}

	for _, field := range []string{"file_path", "path", "absolute_path"} {
		payload, _ := json.Marshal(map[string]any{
			"tool_name":  "apply_patch",
			"tool_input": map[string]any{field: "app/x.py"},
		})
		path, err := codexAgent{}.ParsePostToolHook(payload)
		if err != nil || path != "app/x.py" {
			t.Fatalf("field %s: got %q, %v", field, path, err)
		}
	}

	blocked, err := codexAgent{}.ParseStopHook([]byte(`{"stop_hook_active":true}`))
	if err != nil || !blocked {
		t.Fatalf("stop_hook_active must read as blocked: %v %v", blocked, err)
	}

	out, err := codexAgent{}.BlockStop("fix it")
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]string
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["decision"] != "block" || parsed["reason"] != "fix it" {
		t.Fatalf("got %v", parsed)
	}
}

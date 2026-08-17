package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestAntigravityParsePromptHook(t *testing.T) {
	dir := t.TempDir()
	transcript := filepath.Join(dir, "transcript.jsonl")

	transcripts := map[string]string{
		"role-string-content": `{"role":"assistant","content":"earlier"}
{"role":"user","content":"add a login handler"}`,
		"role-part-content": `{"role":"user","content":[{"type":"text","text":"add a login handler"}]}`,
		"nested-message":    `{"type":"user","message":{"role":"user","content":"add a login handler"}}`,
		"bare-userMessage":  `{"userMessage":"add a login handler"}`,
	}
	for name, content := range transcripts {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(transcript, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			payload, _ := json.Marshal(map[string]any{"invocationNum": 0, "transcriptPath": transcript})
			prompt, err := antigravityAgent{}.ParsePromptHook(payload)
			if err != nil {
				t.Fatal(err)
			}
			if prompt != "add a login handler" {
				t.Fatalf("got %q", prompt)
			}
		})
	}

	t.Run("later-invocations-skip", func(t *testing.T) {
		payload, _ := json.Marshal(map[string]any{"invocationNum": 2, "transcriptPath": transcript})
		prompt, err := antigravityAgent{}.ParsePromptHook(payload)
		if err != nil || prompt != "" {
			t.Fatalf("expected silent skip, got %q, %v", prompt, err)
		}
	})

	t.Run("missing-transcript-fails-open", func(t *testing.T) {
		payload, _ := json.Marshal(map[string]any{"invocationNum": 0, "transcriptPath": filepath.Join(dir, "nope.jsonl")})
		prompt, err := antigravityAgent{}.ParsePromptHook(payload)
		if err != nil || prompt != "" {
			t.Fatalf("expected silent skip, got %q, %v", prompt, err)
		}
	})
}

func TestAntigravityParsePostToolHook(t *testing.T) {
	for _, field := range []string{"TargetFile", "targetFile", "file_path", "path"} {
		payload, _ := json.Marshal(map[string]any{
			"toolCall": map[string]any{
				"name": "write_to_file",
				"args": map[string]any{field: "cmd/server.go"},
			},
		})
		path, err := antigravityAgent{}.ParsePostToolHook(payload)
		if err != nil {
			t.Fatal(err)
		}
		if path != "cmd/server.go" {
			t.Fatalf("field %s: got %q", field, path)
		}
	}

	path, err := antigravityAgent{}.ParsePostToolHook([]byte(`{"toolCall":{"name":"run_command","args":{"CommandLine":"ls"}}}`))
	if err != nil || path != "" {
		t.Fatalf("expected no path for non-edit args, got %q, %v", path, err)
	}
}

func TestAntigravityParseStopHook(t *testing.T) {
	blocked, err := antigravityAgent{}.ParseStopHook([]byte(`{"executionNum":0,"terminationReason":"model_stop"}`))
	if err != nil || blocked {
		t.Fatalf("first stop must not read as already blocked: %v, %v", blocked, err)
	}
	blocked, err = antigravityAgent{}.ParseStopHook([]byte(`{"executionNum":1,"terminationReason":"model_stop"}`))
	if err != nil || !blocked {
		t.Fatalf("continued stop must read as already blocked: %v, %v", blocked, err)
	}
}

func TestAntigravityBlockStop(t *testing.T) {
	out, err := antigravityAgent{}.BlockStop("fix the violations")
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]string
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["decision"] != "continue" || parsed["reason"] != "fix the violations" {
		t.Fatalf("got %v", parsed)
	}
}

func TestAntigravityRenderEnrichment(t *testing.T) {
	out, err := antigravityAgent{}.RenderEnrichment("<bailiff-memory>rules</bailiff-memory>")
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		InjectSteps []struct {
			EphemeralMessage string `json:"ephemeralMessage"`
		} `json:"injectSteps"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.InjectSteps) != 1 || parsed.InjectSteps[0].EphemeralMessage == "" {
		t.Fatalf("got %s", out)
	}
}

func TestAntigravityHooksInstallAndCleanup(t *testing.T) {
	agent := antigravityAgent{}

	t.Run("fresh-workspace", func(t *testing.T) {
		t.Chdir(t.TempDir())
		settings, err := agent.HookSettings("/usr/local/bin/bailiff")
		if err != nil {
			t.Fatal(err)
		}
		if settings != nil {
			t.Fatal("antigravity must not return injectable settings bytes")
		}
		raw, err := os.ReadFile(antigravityHooksFile)
		if err != nil {
			t.Fatalf("hooks file not written: %v", err)
		}
		var hooks map[string]map[string]any
		if err := json.Unmarshal(raw, &hooks); err != nil {
			t.Fatal(err)
		}
		for _, event := range []string{"PreInvocation", "PreToolUse", "PostToolUse", "Stop"} {
			if hooks["bailiff"][event] == nil {
				t.Fatalf("missing %s wiring", event)
			}
		}

		agent.CleanupSession()
		if _, err := os.Stat(antigravityHooksFile); !os.IsNotExist(err) {
			t.Fatal("hooks file should be removed after cleanup")
		}
	})

	t.Run("preserves-user-hooks", func(t *testing.T) {
		t.Chdir(t.TempDir())
		userHooks := []byte(`{"my-hook":{"enabled":true}}`)
		if err := os.MkdirAll(".agents", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(antigravityHooksFile, userHooks, 0o644); err != nil {
			t.Fatal(err)
		}

		if _, err := agent.HookSettings("/usr/local/bin/bailiff"); err != nil {
			t.Fatal(err)
		}
		if raw, _ := os.ReadFile(antigravityHooksBackup); string(raw) != string(userHooks) {
			t.Fatal("user hooks were not backed up")
		}

		agent.CleanupSession()
		if raw, _ := os.ReadFile(antigravityHooksFile); string(raw) != string(userHooks) {
			t.Fatal("user hooks were not restored")
		}
		if _, err := os.Stat(antigravityHooksBackup); !os.IsNotExist(err) {
			t.Fatal("backup file should be gone after restore")
		}
	})

	t.Run("crashed-session-leftover", func(t *testing.T) {
		t.Chdir(t.TempDir())
		// a session that died before cleanup leaves bailiff's hooks file behind
		if _, err := agent.HookSettings("/usr/local/bin/bailiff"); err != nil {
			t.Fatal(err)
		}

		// next session must overwrite bailiff's own leftover without
		// treating it as user hooks to back up
		if _, err := agent.HookSettings("/usr/local/bin/bailiff"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(antigravityHooksBackup); !os.IsNotExist(err) {
			t.Fatal("bailiff's own leftover must not be backed up")
		}
		agent.CleanupSession()
	})
}

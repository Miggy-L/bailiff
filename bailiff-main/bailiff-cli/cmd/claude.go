package cmd

import (
	"encoding/json"
	"fmt"
	"os/exec"
)

// claudeAgent adapts Claude Code to bailiff's Agent interface: it knows how to
// wire bailiff in via Claude Code's --settings hooks, how to run a headless
// judge call, and how to decode Claude Code's hook payload JSON. It is the
// reference implementation for the interface — new agents follow this file's
// shape.
type claudeAgent struct{}

func (claudeAgent) Name() string  { return "claude" }
func (claudeAgent) Short() string { return "Use Claude with Bailiff" }

// claudeJudgeModel is the model used for the end-of-turn convention review. A
// small fast model keeps the per-turn cost and latency low; the judging task
// (diff + a handful of rules) does not need a frontier model.
const claudeJudgeModel = "haiku"

// JudgeModel reports the judge model for the audit log's session record.
func (claudeAgent) JudgeModel() string { return claudeJudgeModel }

// MemoryPolicy: supervised sessions turn Claude Code's auto-memory off (see
// HookSettings), so memory.json is the only persistent memory in play.
func (claudeAgent) MemoryPolicy() string {
	return "disabled (autoMemoryEnabled=false in session settings)"
}

// HookSettings builds the Claude Code settings that wire bailiff in as a
// supervisor: a UserPromptSubmit hook that enriches every prompt with
// relevant memories, PreToolUse and PostToolUse hooks around every file edit
// (`bailiff pretool` as a gate — currently a no-op — and `bailiff posttool`
// as an edit recorder), and a Stop hook for the end-of-turn review. exePath
// is quoted in case the binary lives in a path with spaces, since hook
// commands are run through a shell.
func (claudeAgent) HookSettings(exePath string) ([]byte, error) {
	hook := func(subcommand string) map[string]any {
		return map[string]any{
			"type":    "command",
			"command": fmt.Sprintf("%q %s", exePath, subcommand),
		}
	}
	// reviewer: when Claude tries to end its turn, judge the turn's
	// cumulative diff against team conventions; violations block the stop and
	// are fed back for Claude to fix. Generous timeout because this makes a
	// model call.
	reviewHook := hook("review")
	reviewHook["timeout"] = 120
	settings := map[string]any{
		// the agent's own persistent memory is a second, unversioned
		// rulebook that can contradict memory.json (observed live: a saved
		// "user prefers camelCase" preference vs the team's snake_case
		// rule); supervised sessions run with it off, and the audit log's
		// session_start entry records that. Both the setting and the env
		// var are set — the documented redundancy. In-repo CLAUDE.md files
		// still load; being versioned with the code, they are auditable.
		"autoMemoryEnabled": false,
		"env": map[string]any{
			"CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
		},
		"hooks": map[string]any{
			"UserPromptSubmit": []any{
				map[string]any{
					"hooks": []any{hook("enrich")},
				},
			},
			// gate: runs before each file edit, able to deny it outright;
			// placeholder for deterministic rules like protected paths and
			// forbidden imports (currently a no-op)
			"PreToolUse": []any{
				map[string]any{
					"matcher": "Edit|Write|MultiEdit",
					"hooks":   []any{hook("pretool")},
				},
			},
			// recorder: notes which files each edit touched, so the
			// end-of-turn review knows what to diff
			"PostToolUse": []any{
				map[string]any{
					"matcher": "Edit|Write|MultiEdit",
					"hooks":   []any{hook("posttool")},
				},
			},
			"Stop": []any{
				map[string]any{
					"hooks": []any{reviewHook},
				},
			},
		},
	}
	return json.MarshalIndent(settings, "", "  ")
}

// SessionCommand launches Claude Code with bailiff's hook settings attached.
func (claudeAgent) SessionCommand(settingsPath string, extraArgs []string) *exec.Cmd {
	args := append([]string{"--settings", settingsPath}, extraArgs...)
	return exec.Command("claude", args...)
}

// JudgeCommand builds the headless Claude Code judge call; runJudge executes
// it under the session's endpoint policy.
func (claudeAgent) JudgeCommand(prompt string) *exec.Cmd {
	return exec.Command("claude", "-p", prompt, "--model", claudeJudgeModel)
}

// RenderEnrichment returns the memory block unchanged: Claude Code appends a
// UserPromptSubmit hook's plain-text stdout to the model's context directly.
func (claudeAgent) RenderEnrichment(context string) ([]byte, error) {
	return []byte(context), nil
}

// ParsePromptHook decodes the JSON Claude Code pipes to a UserPromptSubmit
// hook. Only the prompt text is needed; other fields are ignored.
func (claudeAgent) ParsePromptHook(raw []byte) (string, error) {
	return parsePromptText(raw)
}

// ParsePostToolHook decodes the PostToolUse payload down to the one field the
// recorder cares about: which file the tool just modified.
func (claudeAgent) ParsePostToolHook(raw []byte) (string, error) {
	var input struct {
		ToolInput struct {
			FilePath string `json:"file_path"`
		} `json:"tool_input"`
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		return "", err
	}
	return input.ToolInput.FilePath, nil
}

// ParseStopHook decodes the Stop payload's stop_hook_active field.
func (claudeAgent) ParseStopHook(raw []byte) (bool, error) {
	return parseStopHookActive(raw)
}

// BlockStop renders the Stop-hook JSON that keeps Claude working and delivers
// reason as feedback it must act on.
func (claudeAgent) BlockStop(reason string) ([]byte, error) {
	return blockStopJSON("block", reason)
}

func init() {
	registerAgent(claudeAgent{})
}

package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// geminiAgent adapts Gemini CLI to bailiff's Agent interface. Gemini's hook
// system is close to Claude Code's but differs in every surface detail this
// interface exists to isolate: event names (BeforeAgent / AfterTool /
// AfterAgent instead of UserPromptSubmit / PostToolUse / Stop), hook timeouts
// in milliseconds instead of seconds, context injection via a JSON
// hookSpecificOutput envelope instead of plain stdout, decision "deny"
// instead of "block", and settings delivered through an environment variable
// because gemini has no --settings flag.
type geminiAgent struct{}

func (geminiAgent) Name() string  { return "gemini" }
func (geminiAgent) Short() string { return "Use Gemini CLI with Bailiff" }

// geminiJudgeModel is the model used for the end-of-turn convention review —
// a cheap fast tier, since judging a diff against a handful of rules needs no
// frontier model.
const geminiJudgeModel = "gemini-3-flash"

// JudgeModel reports the judge model for the audit log's session record.
func (geminiAgent) JudgeModel() string { return geminiJudgeModel }

// MemoryPolicy: HookSettings denies writes to gemini's persistent memory
// file, but gemini 0.5x loads the global ~/.gemini/GEMINI.md into context
// unconditionally (no setting gates it; the only workaround, GEMINI_CLI_HOME,
// would relocate credentials too), so reads cannot be turned off and the
// trail says exactly that.
func (geminiAgent) MemoryPolicy() string {
	return "writes disabled (policy denies edits to ~/.gemini/GEMINI.md); global GEMINI.md context still loads — gemini has no read switch"
}

// geminiMemoryPolicyFile is where HookSettings writes the deny policy below;
// a stable name in the OS temp dir, overwritten each session, referenced
// from the injected settings via policyPaths.
var geminiMemoryPolicyFile = filepath.Join(os.TempDir(), "bailiff-gemini-memory-policy.toml")

// geminiMemoryPolicy blocks persistent-memory writes during a supervised
// session. Since v0.44 gemini has no save_memory tool — the model persists
// memory by editing ~/.gemini/GEMINI.md with the ordinary write_file and
// replace tools — so the block is a policy-engine deny rule on those tools'
// arguments, the mechanism 0.5x recommends for tool restrictions.
const geminiMemoryPolicy = `# written by bailiff: deny persistent-memory writes in supervised sessions
[[rule]]
toolName = ["write_file", "replace"]
argsPattern = "\\.gemini[/\\\\]+GEMINI\\.md"
decision = "deny"
priority = 100
`

// geminiEditTools matches Gemini CLI's file-mutating tool names (write_file
// creates/overwrites, replace edits in place; edit covers newer aliases), so
// the pretool gate and posttool recorder fire only on edits, mirroring the
// Edit|Write|MultiEdit matcher on the Claude side.
const geminiEditTools = "write_file|replace|edit"

// HookSettings builds the Gemini CLI settings that wire bailiff in as a
// supervisor: BeforeAgent enriches every prompt, BeforeTool gates and
// AfterTool records every file edit, and AfterAgent runs the end-of-turn
// review. Hook commands carry --agent=gemini explicitly instead of relying on
// the BAILIFF_AGENT env var, because gemini runs hooks with a sanitized
// environment that may not forward bailiff's variables.
func (geminiAgent) HookSettings(exePath string) ([]byte, error) {
	hook := func(subcommand string) map[string]any {
		return map[string]any{
			"type":    "command",
			"command": fmt.Sprintf("%q %s --agent=gemini", exePath, subcommand),
			"name":    "bailiff-" + subcommand,
		}
	}
	reviewHook := hook("review")
	reviewHook["timeout"] = 120000
	if err := os.WriteFile(geminiMemoryPolicyFile, []byte(geminiMemoryPolicy), 0o644); err != nil {
		return nil, fmt.Errorf("failed to write gemini memory policy: %w", err)
	}
	settings := map[string]any{
		// the agent's own persistent memory is a second, unversioned
		// rulebook that can contradict memory.json; supervised sessions
		// block writes to it (see geminiMemoryPolicy) and pin the
		// experimental auto-memory miner off. tools.exclude covers the
		// save_memory tool of pre-0.44 CLIs, where it still exists.
		"policyPaths":  []any{geminiMemoryPolicyFile},
		"experimental": map[string]any{"autoMemory": false},
		"tools":        map[string]any{"exclude": []any{"save_memory"}},
		"hooks": map[string]any{
			// enricher: retrieves and injects relevant memories on every prompt
			"BeforeAgent": []any{
				map[string]any{
					"hooks": []any{hook("enrich")},
				},
			},
			// gate: runs before each file edit, able to deny it outright
			// (currently a no-op, same as on the Claude side)
			"BeforeTool": []any{
				map[string]any{
					"matcher": geminiEditTools,
					"hooks":   []any{hook("pretool")},
				},
			},
			// recorder: notes which files each edit touched, so the
			// end-of-turn review knows what to diff
			"AfterTool": []any{
				map[string]any{
					"matcher": geminiEditTools,
					"hooks":   []any{hook("posttool")},
				},
			},
			// reviewer: when the agent tries to end its turn, judge the
			// turn's cumulative diff against team conventions. Generous
			// timeout because this makes a model call — and unlike Claude
			// Code's seconds, gemini timeouts are milliseconds.
			"AfterAgent": []any{
				map[string]any{
					"hooks": []any{reviewHook},
				},
			},
		},
	}
	return json.MarshalIndent(settings, "", "  ")
}

// SessionCommand launches Gemini CLI with bailiff's hook settings attached.
// Gemini has no --settings flag; the injectable layer is the system settings
// file, whose path GEMINI_CLI_SYSTEM_SETTINGS_PATH overrides. System settings
// merge with (and take precedence over) the user's own settings, and bailiff's
// file defines only hooks, so the rest of the user's configuration is
// untouched — but a machine with real enterprise-managed system settings
// would be shadowed for the session.
func (geminiAgent) SessionCommand(settingsPath string, extraArgs []string) *exec.Cmd {
	cmd := exec.Command("gemini", extraArgs...)
	cmd.Env = append(os.Environ(), "GEMINI_CLI_SYSTEM_SETTINGS_PATH="+settingsPath)
	return cmd
}

// JudgeCommand builds the headless Gemini CLI judge call; runJudge executes
// it under the session's endpoint policy. --skip-trust bypasses gemini's
// trusted-directory gate, which otherwise refuses headless runs in any
// directory not interactively trusted and would fail every review open. The
// judge runs from the OS temp directory because headless gemini acts
// agentically — observed live: a judge call ran the project's test suite
// unprompted — and the diff to judge is already in the prompt, so the
// workspace has nothing to offer it.
func (geminiAgent) JudgeCommand(prompt string) *exec.Cmd {
	judge := exec.Command("gemini", "-p", prompt, "-m", geminiJudgeModel, "--skip-trust")
	judge.Dir = os.TempDir()
	return judge
}

// RenderEnrichment wraps the memory block in the JSON envelope a BeforeAgent
// hook must print for gemini to append it to the model's context — plain
// stdout is not injected the way Claude Code does it.
func (geminiAgent) RenderEnrichment(context string) ([]byte, error) {
	return json.Marshal(map[string]any{
		"hookSpecificOutput": map[string]any{
			"additionalContext": context,
		},
	})
}

// ParsePromptHook decodes the JSON gemini pipes to a BeforeAgent hook. Only
// the prompt text is needed; other fields are ignored.
func (geminiAgent) ParsePromptHook(raw []byte) (string, error) {
	return parsePromptText(raw)
}

// ParsePostToolHook decodes the AfterTool payload down to the edited file
// path. Gemini's file tools do not share one argument name — write_file and
// replace use file_path, others use path or absolute_path — so the first
// populated field wins.
func (geminiAgent) ParsePostToolHook(raw []byte) (string, error) {
	var input struct {
		ToolInput struct {
			FilePath     string `json:"file_path"`
			Path         string `json:"path"`
			AbsolutePath string `json:"absolute_path"`
		} `json:"tool_input"`
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		return "", err
	}
	for _, p := range []string{input.ToolInput.FilePath, input.ToolInput.Path, input.ToolInput.AbsolutePath} {
		if p != "" {
			return p, nil
		}
	}
	return "", nil
}

// ParseStopHook decodes the AfterAgent payload's stop_hook_active field (same
// field and semantics as Claude Code's Stop hook).
func (geminiAgent) ParseStopHook(raw []byte) (bool, error) {
	return parseStopHookActive(raw)
}

// BlockStop renders the AfterAgent hook JSON that keeps gemini working and
// delivers reason as feedback it must act on. Gemini's vocabulary for this is
// decision "deny".
func (geminiAgent) BlockStop(reason string) ([]byte, error) {
	return blockStopJSON("deny", reason)
}

func init() {
	registerAgent(geminiAgent{})
}

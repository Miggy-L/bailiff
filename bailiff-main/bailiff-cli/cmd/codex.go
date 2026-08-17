package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
)

// codexAgent adapts OpenAI's Codex CLI to bailiff's Agent interface. Codex's
// hooks engine (v0.114+, on by default in current releases) is deliberately
// Claude Code-compatible — same event names, payload shapes, and blocking
// semantics — so this adapter mostly reuses the shared Claude-shaped helpers.
// What differs: hook wiring lives in a workspace file (.codex/hooks.json,
// installed and restored like antigravity's), injected hooks need the hook
// trust gate bypassed on launch, and the judge runs through `codex exec`.
type codexAgent struct{}

func (codexAgent) Name() string  { return "codex" }
func (codexAgent) Short() string { return "Use OpenAI Codex CLI with Bailiff" }

// codexJudgeModel is the model used for the end-of-turn convention review —
// a cheap fast tier, since judging a diff against a handful of rules needs
// no frontier model.
const codexJudgeModel = "gpt-5.6-luna"

// JudgeModel reports the judge model for the audit log's session record.
func (codexAgent) JudgeModel() string { return codexJudgeModel }

// MemoryPolicy: SessionCommand forces Codex's "memories" feature off, so a
// user who opted into it still runs supervised sessions without the second
// rulebook. In-repo AGENTS.md files still load; versioned with the code,
// they are auditable.
func (codexAgent) MemoryPolicy() string {
	return "disabled (features.memories forced off on the session command)"
}

// codexEditTools matches Codex's file-mutating tool names: apply_patch plus
// its Claude-compatible aliases. Shell commands (`Bash`) are deliberately not
// matched, mirroring the other agents.
const codexEditTools = "^(apply_patch|Edit|Write)$"

// codexHooksFile is where Codex reads project-scoped hooks. Codex has no
// flag to inject a hooks file per session, so bailiff writes this into the
// workspace for the session's duration and restores it afterwards.
const codexHooksFile = ".codex/hooks.json"

// codexHooksBackup parks a pre-existing user hooks file during a supervised
// session so CleanupSession can restore it.
const codexHooksBackup = ".codex/hooks.json.bailiff-bak"

// codexOwnedHooks reports whether a hooks file was written by bailiff:
// a single top-level "hooks" key whose commands carry bailiff's agent flag.
func codexOwnedHooks(raw []byte) bool {
	var parsed map[string]json.RawMessage
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return false
	}
	_, ok := parsed["hooks"]
	return ok && len(parsed) == 1 && bytes.Contains(raw, []byte("--agent=codex"))
}

// HookSettings builds bailiff's hook wiring and writes it to the workspace
// hooks file itself (returning nil bytes — there is no injectable settings
// file to hand codex). The events and payload schema are Claude Code's:
// UserPromptSubmit enriches every prompt (plain stdout becomes context),
// PreToolUse gates and PostToolUse records every file edit, and Stop runs
// the end-of-turn review with {"decision":"block"} semantics. Hook commands
// carry --agent=codex explicitly, the same defense the gemini and
// antigravity adapters use against sanitized hook environments.
func (codexAgent) HookSettings(exePath string) ([]byte, error) {
	hook := func(subcommand string, timeout int) map[string]any {
		h := map[string]any{
			"type":    "command",
			"command": fmt.Sprintf("%q %s --agent=codex", exePath, subcommand),
		}
		if timeout > 0 {
			h["timeout"] = timeout // seconds
		}
		return h
	}
	settings := map[string]any{
		"hooks": map[string]any{
			// enricher: retrieves and injects relevant memories on every prompt
			"UserPromptSubmit": []any{
				map[string]any{"hooks": []any{hook("enrich", 0)}},
			},
			// gate: runs before each file edit, able to deny it outright
			// (currently a no-op, same as on the Claude side)
			"PreToolUse": []any{
				map[string]any{"matcher": codexEditTools, "hooks": []any{hook("pretool", 0)}},
			},
			// recorder: notes which files each edit touched, so the
			// end-of-turn review knows what to diff
			"PostToolUse": []any{
				map[string]any{"matcher": codexEditTools, "hooks": []any{hook("posttool", 0)}},
			},
			// reviewer: when the agent tries to end its turn, judge the
			// turn's cumulative diff against team conventions. Generous
			// timeout because this makes a model call; codex timeouts are
			// seconds.
			"Stop": []any{
				map[string]any{"hooks": []any{hook("review", 120)}},
			},
		},
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := installWorkspaceHooks(codexHooksFile, codexHooksBackup, data, codexOwnedHooks); err != nil {
		return nil, err
	}
	return nil, nil
}

// CleanupSession restores the workspace hooks file after the session.
func (codexAgent) CleanupSession() {
	cleanupWorkspaceHooks(codexHooksFile, codexHooksBackup, codexOwnedHooks)
}

// SessionCommand launches Codex with the workspace hooks bailiff installed.
// --dangerously-bypass-hook-trust skips the one-time interactive trust
// approval for the hooks bailiff itself just wrote — without it the injected
// hooks silently never fire. features.memories=false keeps Codex's
// persistent memory off for the session regardless of the user's own config.
func (codexAgent) SessionCommand(settingsPath string, extraArgs []string) *exec.Cmd {
	args := append([]string{
		"--dangerously-bypass-hook-trust",
		"-c", "features.memories=false",
	}, extraArgs...)
	return exec.Command("codex", args...)
}

// JudgeCommand builds the headless judge call; runJudge executes it under
// the session's endpoint policy. The judge runs `codex exec` from the OS
// temp directory with a read-only sandbox and no session persistence — the
// diff to judge is already in the prompt, so the workspace has nothing to
// offer it. --skip-git-repo-check is required outside a repository.
func (codexAgent) JudgeCommand(prompt string) *exec.Cmd {
	judge := exec.Command("codex", "exec",
		"-m", codexJudgeModel,
		"--sandbox", "read-only",
		"--ephemeral",
		"--skip-git-repo-check",
		prompt)
	judge.Dir = os.TempDir()
	return judge
}

// RenderEnrichment returns the memory block unchanged: like Claude Code,
// codex appends a UserPromptSubmit hook's plain-text stdout to the model's
// context directly.
func (codexAgent) RenderEnrichment(context string) ([]byte, error) {
	return []byte(context), nil
}

// ParsePromptHook decodes the Claude-shaped {"prompt": ...} payload.
func (codexAgent) ParsePromptHook(raw []byte) (string, error) {
	return parsePromptText(raw)
}

// ParsePostToolHook decodes the PostToolUse payload down to the edited file
// path. apply_patch and its aliases carry the path in tool_input; the field
// name has not been verified live, so the first populated candidate wins,
// mirroring the gemini adapter's defensive parsing.
func (codexAgent) ParsePostToolHook(raw []byte) (string, error) {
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

// ParseStopHook decodes the Stop payload's stop_hook_active field (same
// field and semantics as Claude Code's; bailiff's blocked-stop marker backs
// it up regardless).
func (codexAgent) ParseStopHook(raw []byte) (bool, error) {
	return parseStopHookActive(raw)
}

// BlockStop renders the Stop-hook JSON that keeps codex working and delivers
// reason as feedback it must act on. Codex's vocabulary matches Claude
// Code's: decision "block".
func (codexAgent) BlockStop(reason string) ([]byte, error) {
	return blockStopJSON("block", reason)
}

func init() {
	registerAgent(codexAgent{})
}

package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// antigravityAgent adapts Antigravity CLI (agy) — Google's successor to Gemini
// CLI — to bailiff's Agent interface. Its hook system differs from both
// existing agents in every surface this interface isolates: event names
// (PreInvocation / PreToolUse / PostToolUse / Stop), hooks configured through
// a workspace file (.agents/hooks.json) with no settings-injection flag or
// environment variable, timeouts in seconds (like Claude Code, unlike
// gemini's milliseconds), context injection via a PreInvocation injectSteps
// envelope, and stop-block via decision "continue". There is no prompt-submit
// event at all: the engineer's prompt is recovered from the session
// transcript the PreInvocation payload points at.
type antigravityAgent struct{}

func (antigravityAgent) Name() string  { return "antigravity" }
func (antigravityAgent) Short() string { return "Use Antigravity CLI (agy) with Bailiff" }

// antigravityJudgeModel is the model used for the end-of-turn convention
// review — a cheap fast tier, since judging a diff against a handful of rules
// needs no frontier model.
const antigravityJudgeModel = "gemini-3.6-flash-high"

// JudgeModel reports the judge model for the audit log's session record.
func (antigravityAgent) JudgeModel() string { return antigravityJudgeModel }

// MemoryPolicy: agy's "memories" are knowledge items served by its language
// server (account-side, not a local file), and neither the CLI flags nor any
// local config expose a switch — inspected agy 1.1.x directly. The audit
// trail says so rather than pretending.
func (antigravityAgent) MemoryPolicy() string {
	return "not disabled (agy exposes no supported switch; memories are account-side knowledge items)"
}

// antigravityEditTools matches Antigravity's file-mutating tool names, so the
// pretool gate and posttool recorder fire only on edits, mirroring the
// Edit|Write|MultiEdit matcher on the Claude side.
const antigravityEditTools = "write_to_file|replace_file_content|multi_replace_file_content"

// antigravityHooksFile is where agy reads workspace hooks. Unlike Claude Code
// (--settings flag) and Gemini CLI (settings-path env var), agy offers no way
// to inject hook configuration per session, so bailiff writes this file into
// the workspace for the session's duration and restores it afterwards.
const antigravityHooksFile = ".agents/hooks.json"

// antigravityHooksBackup is where a pre-existing hooks.json is parked during a
// supervised session so CleanupSession can restore it.
const antigravityHooksBackup = ".agents/hooks.json.bailiff-bak"

// HookSettings builds bailiff's hook wiring and writes it to the workspace
// hooks file itself (returning nil bytes, since there is no injectable
// settings file to hand agy). PreInvocation enriches the model's context,
// PreToolUse gates and PostToolUse records every file edit, and Stop runs the
// end-of-turn review. Hook commands carry --agent=antigravity explicitly, the
// same defense the gemini adapter uses against sanitized hook environments.
func (antigravityAgent) HookSettings(exePath string) ([]byte, error) {
	hook := func(subcommand string, timeout int) map[string]any {
		return map[string]any{
			"type":    "command",
			"command": fmt.Sprintf("%q %s --agent=antigravity", exePath, subcommand),
			"timeout": timeout,
		}
	}
	editHook := func(subcommand string) map[string]any {
		return map[string]any{
			"matcher": antigravityEditTools,
			"hooks":   []any{hook(subcommand, 30)},
		}
	}
	settings := map[string]any{
		"bailiff": map[string]any{
			"enabled": true,
			// enricher: injects relevant memories before the model runs
			"PreInvocation": []any{hook("enrich", 30)},
			// gate: runs before each file edit, able to deny it outright
			// (currently a no-op, same as on the Claude side)
			"PreToolUse": []any{editHook("pretool")},
			// recorder: notes which files each edit touched, so the
			// end-of-turn review knows what to diff
			"PostToolUse": []any{editHook("posttool")},
			// reviewer: when the agent tries to end its turn, judge the
			// turn's cumulative diff against team conventions. Generous
			// timeout because this makes a model call; agy timeouts are
			// seconds.
			"Stop": []any{hook("review", 120)},
		},
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := installAntigravityHooks(data); err != nil {
		return nil, err
	}
	return nil, nil
}

// installAntigravityHooks places bailiff's hook config at the workspace hooks
// path via the shared workspace-hooks helper.
func installAntigravityHooks(data []byte) error {
	return installWorkspaceHooks(antigravityHooksFile, antigravityHooksBackup, data, antigravityOwnedHooks)
}

// antigravityOwnedHooks reports whether a hooks file was written by bailiff,
// recognized by its single top-level "bailiff" key.
func antigravityOwnedHooks(raw []byte) bool {
	var parsed map[string]json.RawMessage
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return false
	}
	_, ok := parsed["bailiff"]
	return ok && len(parsed) == 1
}

// CleanupSession restores the workspace hooks file after the session.
// runSupervised calls this via the optional cleanup interface once the
// session ends.
func (antigravityAgent) CleanupSession() {
	cleanupWorkspaceHooks(antigravityHooksFile, antigravityHooksBackup, antigravityOwnedHooks)
}

// SessionCommand launches agy; the hook wiring is already on disk where agy
// looks for it (HookSettings wrote it), so settingsPath is unused.
func (antigravityAgent) SessionCommand(settingsPath string, extraArgs []string) *exec.Cmd {
	return exec.Command("agy", extraArgs...)
}

// JudgeCommand builds the headless agy judge call; runJudge executes it under
// the session's endpoint policy. It runs from the OS temp directory so the
// workspace hooks file bailiff installed does not load into the judge's own
// session — the BAILIFF_JUDGE guard from judgeEnv remains as defense in depth
// for global hooks.
func (antigravityAgent) JudgeCommand(prompt string) *exec.Cmd {
	judge := exec.Command("agy", "-p", prompt, "--model", antigravityJudgeModel, "--output-format", "text")
	judge.Dir = os.TempDir()
	return judge
}

// RenderEnrichment wraps the memory block in the PreInvocation response
// envelope. An ephemeralMessage reaches the model's context for this
// invocation without being persisted into the conversation history, which is
// the right lifetime for retrieved conventions.
func (antigravityAgent) RenderEnrichment(context string) ([]byte, error) {
	return json.Marshal(map[string]any{
		"injectSteps": []any{
			map[string]any{"ephemeralMessage": context},
		},
	})
}

// ParsePromptHook recovers the engineer's prompt from a PreInvocation
// payload. Antigravity has no prompt-submit hook, so the payload carries no
// prompt text — only invocationNum and the transcript path. Enrichment runs
// once per turn (invocationNum 0, the model call right after the engineer's
// message) and the prompt is read back from the transcript; any shape this
// parser does not recognize yields "" and the enricher skips silently,
// preserving fail-open.
func (antigravityAgent) ParsePromptHook(raw []byte) (string, error) {
	var input struct {
		InvocationNum  int    `json:"invocationNum"`
		TranscriptPath string `json:"transcriptPath"`
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		return "", err
	}
	if input.InvocationNum != 0 || input.TranscriptPath == "" {
		return "", nil
	}
	return lastUserMessage(input.TranscriptPath), nil
}

// lastUserMessage scans a transcript.jsonl from the end for the most recent
// user message. Transcripts grow with the session and this runs on every
// prompt, so only a bounded tail is read — the user's message is always near
// the end. The transcript format is not documented, so this recognizes the
// common shapes defensively ({"role":"user","content":...} directly or under
// "message", string or text-part content, or a bare "userMessage" field) and
// returns "" when nothing matches.
func lastUserMessage(transcriptPath string) string {
	transcript, err := os.Open(transcriptPath)
	if err != nil {
		return ""
	}
	defer transcript.Close()
	tail, truncated, err := readTail(transcript, 256*1024)
	if err != nil {
		return ""
	}
	if truncated {
		// the window start is mid-line; drop the partial first line
		if i := bytes.IndexByte(tail, '\n'); i >= 0 {
			tail = tail[i+1:]
		}
	}
	lines := strings.Split(string(tail), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if text := userTextFrom(entry); text != "" {
			return text
		}
	}
	return ""
}

// userTextFrom extracts user-message text from one decoded transcript entry,
// returning "" for entries that are not user messages.
func userTextFrom(entry map[string]any) string {
	if role, _ := entry["role"].(string); role == "user" {
		return userContentText(entry["content"])
	}
	if kind, _ := entry["type"].(string); kind == "user" {
		if msg, ok := entry["message"].(map[string]any); ok {
			return userContentText(msg["content"])
		}
	}
	if text, ok := entry["userMessage"].(string); ok {
		return text
	}
	return ""
}

// userContentText flattens a message content field: either a plain string or
// a list of parts holding "text" fields.
func userContentText(content any) string {
	switch c := content.(type) {
	case string:
		return c
	case []any:
		var parts []string
		for _, part := range c {
			if pm, ok := part.(map[string]any); ok {
				if text, ok := pm["text"].(string); ok && text != "" {
					parts = append(parts, text)
				}
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

// ParsePostToolHook decodes the PostToolUse payload down to the edited file
// path. Antigravity's file tools carry the path in toolCall.args; the field
// name follows the TargetFile convention, with fallbacks for the variants
// other tools use — the first populated field wins.
func (antigravityAgent) ParsePostToolHook(raw []byte) (string, error) {
	var input struct {
		ToolCall struct {
			Args map[string]any `json:"args"`
		} `json:"toolCall"`
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		return "", err
	}
	for _, key := range []string{"TargetFile", "targetFile", "file_path", "filePath", "path", "AbsolutePath", "absolute_path"} {
		if value, ok := input.ToolCall.Args[key].(string); ok && value != "" {
			return value, nil
		}
	}
	return "", nil
}

// ParseStopHook decodes the Stop payload: executionNum counts execution
// attempts for the turn, so a non-zero value means a stop was already blocked
// (and continued) at least once — the signal to let the turn end rather than
// loop forever.
func (antigravityAgent) ParseStopHook(raw []byte) (bool, error) {
	var input struct {
		ExecutionNum int `json:"executionNum"`
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		return false, err
	}
	return input.ExecutionNum > 0, nil
}

// BlockStop renders the Stop hook JSON that keeps agy working and delivers
// reason as feedback it must act on. Antigravity's vocabulary for this is
// decision "continue".
func (antigravityAgent) BlockStop(reason string) ([]byte, error) {
	return blockStopJSON("continue", reason)
}

func init() {
	registerAgent(antigravityAgent{})
}

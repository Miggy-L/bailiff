package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/spf13/cobra"
)

// Agent abstracts one supervised coding agent (Claude Code today; Gemini CLI,
// Codex, etc. later). Bailiff's supervision pipeline is agent-agnostic —
// memory retrieval, diff collection, the review loop, and the audit log never
// change — but each agent has its own hook mechanism, hook payload shapes, and
// headless invocation, and this interface isolates exactly those. To add a new
// agent: implement Agent in a new file and call registerAgent from that file's
// init; the `bailiff <name>` subcommand is generated automatically.
type Agent interface {
	// Name is the agent's registry key, its subcommand name
	// (`bailiff <name>`), and the value hooks read from BAILIFF_AGENT.
	Name() string
	// Short is the one-line help text for the agent's subcommand.
	Short() string
	// HookSettings returns the agent-native configuration that wires
	// bailiff's hook subcommands (enrich, pretool, posttool, review) into a
	// session. exePath is this bailiff binary, quoted appropriately by the
	// implementation if hook commands run through a shell. Return nil if the
	// agent needs no settings file.
	HookSettings(exePath string) ([]byte, error)
	// SessionCommand builds the interactive session process. settingsPath is
	// the temp file holding HookSettings (empty when HookSettings returned
	// nil); extraArgs are passed through from the bailiff command line.
	SessionCommand(settingsPath string, extraArgs []string) *exec.Cmd
	// JudgeCommand builds the headless invocation of the agent's judge model
	// for prompt. runJudge executes it under the session's endpoint policy
	// and the BAILIFF_JUDGE guard, so implementations set only the argv (and
	// working directory if needed), never the environment.
	JudgeCommand(prompt string) *exec.Cmd
	// JudgeModel names the model Judge calls, recorded in the audit log so
	// every verdict can be traced to the model that produced it.
	JudgeModel() string
	// MemoryPolicy states what HookSettings does about the agent's own
	// persistent off-project memory (Claude auto-memory, Gemini saved
	// memories, ...), recorded in the session_start audit entry. Agent
	// memory is a rival rulebook — a persistent instruction store outside
	// memory.json, unversioned and unaudited — so supervised sessions
	// disable it where the agent supports that, and the trail says so
	// either way. Start the string with "disabled" only when the settings
	// actually turn it off.
	MemoryPolicy() string

	// The adapters below decode the JSON this agent pipes to its hooks, so
	// the hook bodies in enrich.go, posttool.go, and review.go stay
	// agent-agnostic.

	// ParsePromptHook extracts the engineer's prompt from the prompt-submit
	// hook payload.
	ParsePromptHook(raw []byte) (string, error)
	// RenderEnrichment wraps the retrieved-memory block in whatever the agent
	// expects on the enrich hook's stdout: Claude Code appends plain text to
	// context, Gemini CLI wants a JSON envelope. The result is printed as-is.
	RenderEnrichment(context string) ([]byte, error)
	// ParsePostToolHook extracts the edited file path from the post-tool
	// hook payload ("" when the payload carries none).
	ParsePostToolHook(raw []byte) (string, error)
	// ParseStopHook reports whether this stop was already blocked once this
	// turn — the signal for the review loop cap.
	ParseStopHook(raw []byte) (bool, error)
	// BlockStop renders the agent-native hook output that keeps the turn
	// from ending and delivers reason as feedback the agent must act on.
	BlockStop(reason string) ([]byte, error)
}

// agentEnvVar tells bailiff's hook subcommands which agent is supervising the
// session they run inside. runSupervised sets it on the launched session and
// the hooks inherit it, so payload parsing and judge calls use the right
// agent even though hooks are separate processes.
const agentEnvVar = "BAILIFF_AGENT"

// defaultAgentName is used when BAILIFF_AGENT is unset, e.g. a hook invoked
// outside a bailiff-launched session.
const defaultAgentName = "claude"

// agentRegistry holds every supported agent, keyed by Name. Agents add
// themselves via registerAgent from their file's init.
var agentRegistry = map[string]Agent{}

// agentFlag lets a hook command name its agent explicitly
// (`bailiff enrich --agent=gemini`). It exists because some agents (Gemini
// CLI) run hooks with a sanitized environment where BAILIFF_AGENT may not
// survive; agents that need it bake the flag into their hook commands.
var agentFlag string

// init mounts the hidden --agent flag on the root command so every hook
// subcommand accepts it.
func init() {
	rootCmd.PersistentFlags().StringVar(&agentFlag, "agent", "", "agent whose hook formats to use")
	_ = rootCmd.PersistentFlags().MarkHidden("agent")
}

// registerAgent adds an agent to the registry and mounts `bailiff <name>` on
// the root command.
func registerAgent(a Agent) {
	agentRegistry[a.Name()] = a
	rootCmd.AddCommand(&cobra.Command{
		Use:          a.Name(),
		Short:        a.Short(),
		SilenceUsage: true, // a refused endpoint policy is a finding, not a usage error
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSupervised(a, args)
		},
	})
}

// activeAgent resolves the agent supervising the current process: the --agent
// flag wins (baked into hook commands by agents whose hook environment is
// sanitized), then BAILIFF_AGENT, then the default agent.
func activeAgent() Agent {
	name := agentFlag
	if name == "" {
		name = os.Getenv(agentEnvVar)
	}
	if name == "" {
		name = defaultAgentName
	}
	if a, ok := agentRegistry[name]; ok {
		return a
	}
	return agentRegistry[defaultAgentName]
}

// runJudge obtains a verdict for prompt from the configured judge backend —
// the agent's own CLI by default, or a native backend (Bedrock,
// OpenAI-compatible) when the config's judge section names one. Config
// resolution fails closed: an unreadable or invalid policy skips the judge
// call rather than reaching an unapproved endpoint.
func runJudge(agent Agent, prompt string) (string, error) {
	cfg, err := loadConfig()
	if err != nil {
		return "", err
	}
	backend, err := resolveJudge(cfg, agent)
	if err != nil {
		return "", err
	}
	return backend.Judge(prompt)
}

// installWorkspaceHooks places bailiff's hook config at hooksFile, for agents
// that read hook wiring only from a workspace file (antigravity, codex). A
// pre-existing user file is parked at backupFile first; a leftover file that
// is bailiff's own (a crashed earlier session) is overwritten without
// disturbing an older backup. owned reports whether raw bytes are bailiff's.
func installWorkspaceHooks(hooksFile, backupFile string, data []byte, owned func([]byte) bool) error {
	if err := os.MkdirAll(filepath.Dir(hooksFile), 0o755); err != nil {
		return fmt.Errorf("failed to create %s: %w", filepath.Dir(hooksFile), err)
	}
	existing, err := os.ReadFile(hooksFile)
	if err == nil && !owned(existing) {
		if _, err := os.Stat(backupFile); err == nil {
			return fmt.Errorf("%s already exists — restore or remove it before starting a session", backupFile)
		}
		if err := os.Rename(hooksFile, backupFile); err != nil {
			return fmt.Errorf("failed to back up %s: %w", hooksFile, err)
		}
	}
	if err := os.WriteFile(hooksFile, data, 0o644); err != nil {
		return fmt.Errorf("failed to write %s: %w", hooksFile, err)
	}
	return nil
}

// cleanupWorkspaceHooks restores the workspace hooks file after a session:
// the user's original comes back from the backup slot, or bailiff's file is
// removed (with its directory, if empty) when there was nothing there
// before. Acts only when the current file is bailiff's own, so it is safe to
// call unconditionally.
func cleanupWorkspaceHooks(hooksFile, backupFile string, owned func([]byte) bool) {
	raw, err := os.ReadFile(hooksFile)
	if err != nil || !owned(raw) {
		return
	}
	if _, err := os.Stat(backupFile); err == nil {
		_ = os.Rename(backupFile, hooksFile)
	} else {
		_ = os.Remove(hooksFile)
		_ = os.Remove(filepath.Dir(hooksFile))
	}
}

// The helpers below cover the hook payload shapes agents share, so each
// adapter states only what differs from the others.

// parsePromptText decodes the {"prompt": ...} payload Claude Code and Gemini
// CLI pipe to their prompt-submit hooks.
func parsePromptText(raw []byte) (string, error) {
	var input struct {
		Prompt string `json:"prompt"`
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		return "", err
	}
	return input.Prompt, nil
}

// parseStopHookActive decodes the {"stop_hook_active": ...} stop payload:
// true means this stop was already blocked once this turn, the signal for the
// review loop cap.
func parseStopHookActive(raw []byte) (bool, error) {
	var input struct {
		StopHookActive bool `json:"stop_hook_active"`
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		return false, err
	}
	return input.StopHookActive, nil
}

// blockStopJSON renders the {"decision", "reason"} envelope every agent uses
// to block a stop; decision carries the agent's own vocabulary ("block" for
// Claude Code, "deny" for gemini, "continue" for antigravity).
func blockStopJSON(decision, reason string) ([]byte, error) {
	return json.Marshal(struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}{Decision: decision, Reason: reason})
}

// runSupervised launches an agent session supervised by bailiff. It writes
// the agent's hook settings to a temporary file, builds the agent's session
// command, and forwards this terminal's stdio so the session stays fully
// interactive. Any extra arguments are passed through to the agent (e.g.
// `bailiff claude -- -p "hello"`).
func runSupervised(agent Agent, extraArgs []string) error {
	// endpoint policy is resolved before anything else and fails closed: a
	// deleted config after an enforcing session, a malformed config, one that
	// requires endpoint env this agent doesn't have, or an endpoint outside
	// an enforcing allow list all refuse the launch rather than running
	// against public defaults
	if err := checkConfigNotDeleted(); err != nil {
		return err
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	endpointEnv, err := cfg.envFor(agent.Name())
	if err != nil {
		return err
	}
	judge, err := resolveJudge(cfg, agent)
	if err != nil {
		return err
	}

	// keep embeddings in sync with memory.json so engineers never need to
	// run `bailiff embed` manually; failure is not fatal because the
	// preflight below reports the session's supervision status either way
	embedded, err := ensureEmbeddings()
	if err != nil {
		fmt.Fprintf(os.Stderr, "bailiff: could not auto-embed memories: %v\n", err)
	}

	// make broken enrichment loud: the hook fails open, so a bad setup would
	// otherwise mean a silently unsupervised session. A successful embed just
	// exercised the whole enrichment stack, so the preflight is redundant then.
	enrichment := "active"
	if !embedded {
		if err := enrichPreflight(); err != nil {
			enrichment = fmt.Sprintf("disabled: %v", err)
			fmt.Fprintf(os.Stderr, "\n⚠️  WARNING: Bailiff memory enrichment is DISABLED for this session.\n   Reason: %v\n   %s will run WITHOUT team memory supervision.\n\n", err, agent.Name())
		}
	}
	if enrichment == "active" {
		fmt.Println("Bailiff memory enrichment active.")
	}

	// open the session's audit record before the agent starts, so every edit
	// and review entry that follows chains back to what was supervising it
	appendAudit(auditEntry{
		Kind:           "session_start",
		Agent:          agent.Name(),
		User:           sessionUser(),
		AgentMemory:    agent.MemoryPolicy(),
		JudgeModel:     judge.Describe(),
		BailiffVersion: bailiffVersion(),
		MemorySetHash:  memorySetHash(),
		Enrichment:     enrichment,
		ConfigHash:     cfg.hash(),
		EndpointEnv:    cfg.envKeys(agent.Name()),
		EgressMode:     cfg.Egress.Mode,
		JudgeBackend:   cfg.Judge.name(),
		Fips140:        fipsStatus(),
	})

	// a blocked-stop marker left by a session that died mid-block must not
	// swallow this session's first review
	_ = os.Remove(blockedStopMarker)
	// baseline the working tree before the agent can touch it, so the review's
	// shell-edit detection never attributes pre-session changes to the agent
	writeTreeSnapshot()
	// catch the hub up before the session starts — this also replicates
	// entries from sessions that ended while the hub was unreachable
	autoHubSync()

	// the hooks must call this same binary, wherever it is installed
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to find executable path: %w", err)
	}

	settings, err := agent.HookSettings(exePath)
	if err != nil {
		return fmt.Errorf("failed to build settings: %w", err)
	}
	// agents whose hook wiring leaves state behind (e.g. antigravity writes a
	// workspace hooks file, having no injectable settings) clean it up here
	if c, ok := agent.(interface{ CleanupSession() }); ok {
		defer c.CleanupSession()
	}

	// write settings to a temp file that lives only as long as the session
	settingsPath := ""
	if settings != nil {
		settingsFile, err := os.CreateTemp("", "bailiff-settings-*.json")
		if err != nil {
			return fmt.Errorf("failed to create settings file: %w", err)
		}
		defer os.Remove(settingsFile.Name())
		if _, err := settingsFile.Write(settings); err != nil {
			return fmt.Errorf("failed to write settings file: %w", err)
		}
		if err := settingsFile.Close(); err != nil {
			return fmt.Errorf("failed to close settings file: %w", err)
		}
		settingsPath = settingsFile.Name()
	}

	execCmd := agent.SessionCommand(settingsPath, extraArgs)
	// hooks run as children of the session and use this to resolve their
	// agent; preserve any environment SessionCommand already set (e.g. the
	// settings-path variable gemini needs). The configured endpoint env goes
	// last-but-one so it overrides inherited values (os/exec keeps the last
	// occurrence of a duplicated key).
	env := execCmd.Env
	if env == nil {
		env = os.Environ()
	}
	env = append(env, endpointEnv...)
	execCmd.Env = append(env, agentEnvVar+"="+agent.Name())
	// wire the child process to this terminal so the session is interactive
	execCmd.Stdin = os.Stdin
	execCmd.Stdout = os.Stdout
	execCmd.Stderr = os.Stderr
	if err := execCmd.Run(); err != nil {
		return fmt.Errorf("error executing %s: %w", agent.Name(), err)
	}
	return nil
}

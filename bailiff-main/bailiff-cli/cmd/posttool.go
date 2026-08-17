package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

// sessionChangesFile records the paths of files the agent touched during the
// current supervised session. The post-tool hook appends to it on every edit;
// the end-of-turn review reads it to know what to diff, and clears it once a
// review passes. It lives in the project directory because hooks run with the
// project as their working directory.
const sessionChangesFile = ".bailiff/session-changes.txt"

// runPostTool is the post-tool hook body, invoked by the supervised agent
// after each file edit. It does no judging — it only records the touched file
// path (decoded from the agent's own payload format) so the end-of-turn
// review knows what changed this turn. Recording instead of reviewing here is
// deliberate: this hook fires on every edit, and mid-task states are
// routinely incomplete, so the expensive LLM review waits until the turn is
// finished. Fails open (exit 0, nothing recorded) so an error here never
// disturbs the session.
func runPostTool() error {
	raw, proceed := hookPayload()
	if !proceed {
		return nil
	}

	filePath, err := activeAgent().ParsePostToolHook(raw)
	if err != nil || filePath == "" {
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(sessionChangesFile), 0o755); err != nil {
		return nil
	}
	changes, err := os.OpenFile(sessionChangesFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return nil
	}
	defer changes.Close()
	fmt.Fprintln(changes, filePath)
	appendAudit(auditEntry{Kind: "edit", File: filePath})
	return nil
}

// posttoolCmd is the plumbing subcommand wired to the agent's post-tool hook
// by `bailiff <agent>`. Hidden because engineers never run it by hand.
var posttoolCmd = &cobra.Command{
	Use:    "posttool",
	Short:  "Hook: records files touched during a supervised session",
	Hidden: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runPostTool()
	},
}

func init() {
	rootCmd.AddCommand(posttoolCmd)
}

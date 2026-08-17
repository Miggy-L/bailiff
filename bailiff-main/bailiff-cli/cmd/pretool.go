package cmd

import (
	"github.com/spf13/cobra"
)

// runPreTool is the pre-tool hook body, invoked by the supervised agent
// before each file edit. It is currently an intentional no-op: it drains the
// hook payload from stdin and exits 0, which allows the tool call to proceed.
// This is the future home of deterministic gates (protected paths, forbidden
// imports, secrets) — to deny an edit, print a reason to stderr and exit with
// code 2, and the agent receives the reason instead of the tool running.
func runPreTool() error {
	// the payload (the proposed tool call) is read and discarded; draining
	// stdin keeps the agent from blocking on the pipe
	hookPayload()
	return nil
}

// pretoolCmd is the plumbing subcommand wired to the agent's pre-tool hook by
// `bailiff <agent>`. Hidden because engineers never run it by hand.
var pretoolCmd = &cobra.Command{
	Use:    "pretool",
	Short:  "Hook: gate that runs before each file edit in a supervised session",
	Hidden: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runPreTool()
	},
}

func init() {
	rootCmd.AddCommand(pretoolCmd)
}

package cmd

import (
	"os"

	"github.com/spf13/cobra"
)

// rootCmd is the base `bailiff` command. Subcommands (claude, embed, search)
// attach themselves to it in their own files' init functions. It has no Run
// of its own, so bare `bailiff` prints usage.
var rootCmd = &cobra.Command{
	Use:   "bailiff",
	Short: "bailiff is a tool used for preventing code drift when working with ai agents",
	Long:  "bailiff is a tool used for preventing code drift when working with ai agents and also making its actions auditable",
}

// Execute runs the root command, dispatching to whichever subcommand the user
// invoked. Cobra already prints the error, so this only sets the exit code.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

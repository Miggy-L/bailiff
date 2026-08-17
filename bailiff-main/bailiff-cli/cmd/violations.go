package cmd

import (
	"fmt"
	"os"

	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/fleet"
	"github.com/spf13/cobra"
)

// violation is one convention violation caught by a blocking review — the
// shared fleet.Violation, aliased so the CLI and the hub server render the
// same structured view from the same audit entries. See the fleet package
// for the parsing rules and the status lifecycle.
type violation = fleet.Violation

// parseViolations extracts violation lines from a judge verdict.
func parseViolations(verdict string) []violation {
	return fleet.ParseViolations(verdict)
}

// collectViolations walks the audit trail and returns every violation a
// blocking review recorded, newest first, attributed to the engineer whose
// session it happened in.
func collectViolations(entries []auditEntry) []violation {
	return fleet.CollectViolations(entries)
}

// auditViolationsCmd exposes the running violation list as
// `bailiff audit violations`.
var auditViolationsCmd = &cobra.Command{
	Use:          "violations",
	Short:        "List every violation blocking reviews have caught, newest first",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		logFile, err := os.Open(auditLogFile)
		if err != nil {
			return fmt.Errorf("no audit log at %s: %w", auditLogFile, err)
		}
		defer logFile.Close()
		entries, chainErr := walkAuditLog(logFile)
		if chainErr != nil {
			fmt.Fprintf(os.Stderr, "warning: %v — listing entries before the break\n", chainErr)
		}
		violations := collectViolations(entries)
		if len(violations) == 0 {
			fmt.Println("no violations recorded")
			return nil
		}
		statusLabels := map[string]string{
			"awaiting_fix":     "awaiting fix",
			"fixed":            "fixed",
			"released_unfixed": "released UNFIXED",
			"released":         "released, unverified",
		}
		for _, v := range violations {
			status := statusLabels[v.Status]
			if status == "" {
				status = v.Status
			}
			who := v.User
			if who == "" {
				who = "unknown"
			}
			fmt.Printf("#%d  %s  [%s]  %s\n", v.Seq, v.Time, status, who)
			if v.File != "" || v.Rule != "" {
				fmt.Printf("    %s: %s\n", v.File, v.Rule)
			}
			fmt.Printf("    %s\n", v.Note)
		}
		return nil
	},
}

func init() {
	auditCmd.AddCommand(auditViolationsCmd)
}

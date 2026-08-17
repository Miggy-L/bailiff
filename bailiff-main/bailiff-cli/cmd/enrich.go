package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/knights-analytics/hugot"
	"github.com/knights-analytics/hugot/options"
	"github.com/spf13/cobra"
)

// enrichTopK and enrichMinScore control how many memories are injected per
// prompt and how relevant they must be. Below the score cutoff a memory is
// considered unrelated to the prompt and left out to avoid polluting context.
// bge similarity scores cluster high: unrelated text still lands around
// 0.40-0.48, so the cutoff sits just above that noise floor.
const enrichTopK = 5
const enrichMinScore = 0.50

// enrichPreflight verifies that prompt enrichment can actually work before a
// supervised session starts: memories have been embedded in this directory,
// the model is downloaded, and the binary was built with the ORT backend
// enabled. The enrich hook itself fails open (prints nothing on error, so
// prompts are never blocked), which means without this up-front check a
// broken setup would result in silently unsupervised sessions.
func enrichPreflight() error {
	if _, err := os.Stat("memory_embeddings.json"); err != nil {
		return fmt.Errorf("no memory_embeddings.json in this directory, run 'bailiff embed' first")
	}
	if _, err := bgeModelPath(); err != nil {
		return err
	}
	session, err := hugot.NewORTSession(context.Background(), options.WithOnnxLibraryPath(onnxLibraryPath()))
	if err != nil {
		return fmt.Errorf("embedding backend unavailable (was the binary built with -tags ORT?): %w", err)
	}
	return session.Destroy()
}

// enrichPrompt is the prompt-submit hook body: it reads the engineer's prompt
// from stdin, retrieves the most relevant memories via semantic search, and
// prints them to stdout. The supervised agent appends anything printed here
// (on exit code 0) to the context the model sees alongside the prompt; the
// active agent decodes its own hook payload format.
//
// It fails open by design: if retrieval breaks for any reason, it prints
// nothing and exits 0 so the engineer's prompt still goes through unblocked.
func enrichPrompt() error {
	raw, proceed := hookPayload()
	if !proceed {
		return nil
	}

	// a prompt submit marks a turn boundary: re-baseline the tree here so
	// edits the engineer made while the agent sat idle are excluded from the
	// coming turn's shell-edit detection. Runs after the judge-session guard
	// above — the judge's own prompt must not erase the baseline mid-review.
	writeTreeSnapshot()

	prompt, err := activeAgent().ParsePromptHook(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bailiff enrich: failed to parse hook input: %v\n", err)
		return nil
	}
	if strings.TrimSpace(prompt) == "" {
		return nil
	}

	relevant, err := relevantMemories(prompt, enrichTopK)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bailiff enrich: memory search failed: %v\n", err)
		return nil
	}
	if len(relevant) == 0 {
		return nil
	}

	var block strings.Builder
	block.WriteString("<bailiff-memory>\n")
	block.WriteString("Team conventions and context relevant to this request (retrieved by Bailiff):\n")
	for _, result := range relevant {
		fmt.Fprintf(&block, "- %s\n", result.label())
	}
	block.WriteString("Follow these conventions wherever they apply to the work below.\n")
	block.WriteString("</bailiff-memory>")

	// each agent consumes the enrich hook's stdout differently (plain text
	// for Claude Code, a JSON envelope for Gemini CLI), so the active agent
	// renders the final bytes
	out, err := activeAgent().RenderEnrichment(block.String())
	if err != nil {
		fmt.Fprintf(os.Stderr, "bailiff enrich: failed to render enrichment: %v\n", err)
		return nil
	}
	fmt.Println(string(out))
	return nil
}

// enrichCmd is the plumbing subcommand the supervised agent invokes on every
// prompt via the hook `bailiff <agent>` installs. Hidden because engineers
// never run it by hand.
var enrichCmd = &cobra.Command{
	Use:    "enrich",
	Short:  "Hook: enrich a prompt with relevant memories",
	Hidden: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return enrichPrompt()
	},
}

func init() {
	rootCmd.AddCommand(enrichCmd)
}

package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/spf13/cobra"
)

// bgeQueryPrefix is the instruction prefix bge-large-en-v1.5 was trained with
// for retrieval queries. Passages are embedded without it.
const bgeQueryPrefix = "Represent this sentence for searching relevant passages: "

// searchResult is an embedded fact plus its similarity score against the
// current query, in the range [-1, 1] (higher is more similar).
type searchResult struct {
	embeddedFact
	Score float32
}

// label renders a result as "(category) text" — the form memories take in
// enrichment blocks, judge prompts, and the audit log.
func (r searchResult) label() string {
	return fmt.Sprintf("(%s) %s", r.Category, r.Text)
}

// relevantMemories retrieves the memories related to query: the topK best
// matches, filtered to those scoring at least enrichMinScore. The prompt
// enricher and the end-of-turn review share this policy but bring their own
// budgets — enrichment keeps injected context small, the review needs recall.
func relevantMemories(query string, topK int) ([]searchResult, error) {
	results, err := searchMemory(query, topK)
	if err != nil {
		return nil, err
	}
	var relevant []searchResult
	for _, result := range results {
		if result.Score >= enrichMinScore {
			relevant = append(relevant, result)
		}
	}
	return relevant, nil
}

// dotProduct is cosine similarity here because both vectors are L2-normalized.
func dotProduct(a, b []float32) float32 {
	var sum float32
	for i := range a {
		sum += a[i] * b[i]
	}
	return sum
}

// searchMemory embeds the query and ranks every fact in
// memory_embeddings.json by cosine similarity, returning the topK best
// matches. This is exact brute-force search: fine up to thousands of facts,
// swap in a vector store (e.g. sqlite-vec) only if the corpus outgrows it.
func searchMemory(query string, topK int) ([]searchResult, error) {
	raw, err := os.ReadFile("memory_embeddings.json")
	if err != nil {
		return nil, fmt.Errorf("failed to read memory_embeddings.json (run 'bailiff embed' first): %w", err)
	}

	var facts []embeddedFact
	if err := json.Unmarshal(raw, &facts); err != nil {
		return nil, fmt.Errorf("failed to unmarshal memory_embeddings.json: %w", err)
	}
	if len(facts) == 0 {
		return nil, fmt.Errorf("memory_embeddings.json contains no facts")
	}

	// queries get the bge instruction prefix; stored passages are unprefixed
	queryEmbeddings, err := embedTexts([]string{bgeQueryPrefix + query})
	if err != nil {
		return nil, err
	}
	queryVector := queryEmbeddings[0]

	// score every fact, then sort descending so the best matches come first
	results := make([]searchResult, len(facts))
	for i, fact := range facts {
		results[i] = searchResult{embeddedFact: fact, Score: dotProduct(queryVector, fact.Embedding)}
	}
	sort.Slice(results, func(i, j int) bool {
		return results[i].Score > results[j].Score
	})

	if topK > len(results) {
		topK = len(results)
	}
	return results[:topK], nil
}

// searchTopK holds the value of the -k/--top flag.
var searchTopK int

// searchCmd exposes searchMemory as the `bailiff search <query>` subcommand,
// printing one "score [category] text" line per match.
var searchCmd = &cobra.Command{
	Use:   "search <query>",
	Short: "Semantic search over embedded memory",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		results, err := searchMemory(args[0], searchTopK)
		if err != nil {
			return err
		}
		for _, result := range results {
			fmt.Printf("%.4f  [%s] %s\n", result.Score, result.Category, result.Text)
		}
		return nil
	},
}

func init() {
	searchCmd.Flags().IntVarP(&searchTopK, "top", "k", 3, "number of results to return")
	rootCmd.AddCommand(searchCmd)
}

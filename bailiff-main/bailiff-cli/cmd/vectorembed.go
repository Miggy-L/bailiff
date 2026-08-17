package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/knights-analytics/hugot"
	"github.com/knights-analytics/hugot/options"
	"github.com/knights-analytics/hugot/pipelines"
	"github.com/spf13/cobra"
)

// onnxLibraryPath returns the directory holding the ONNX Runtime shared
// library: BAILIFF_ONNX_LIB when set (containers, Linux, Intel macOS),
// otherwise Homebrew's Apple Silicon install location.
func onnxLibraryPath() string {
	if path := os.Getenv("BAILIFF_ONNX_LIB"); path != "" {
		return path
	}
	return "/opt/homebrew/opt/onnxruntime/lib"
}

// memoryCategories fixes the embedding order, since Go map iteration is randomized.
var memoryCategories = []string{"personal", "team", "codebase", "architectural"}

// embeddedFact is one memory fact paired with its embedding vector. This is
// the record format of memory_embeddings.json, which the search command reads.
type embeddedFact struct {
	Category  string    `json:"category"`
	Text      string    `json:"text"`
	Embedding []float32 `json:"embedding"`
}

// bgeModelPath returns the directory holding the bge-large-en-v1.5 ONNX model
// and tokenizer files (~/.bailiff/models/bge-large-en-v1.5), erroring early if
// the model has not been downloaded there.
func bgeModelPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("failed to resolve home directory: %w", err)
	}
	modelDir := filepath.Join(home, ".bailiff", "models", "bge-large-en-v1.5")
	if _, err := os.Stat(filepath.Join(modelDir, "model.onnx")); err != nil {
		return "", fmt.Errorf("bge-large-en-v1.5 model not found at %s: %w", modelDir, err)
	}
	return modelDir, nil
}

// embedTexts runs bge-large-en-v1.5 locally via ONNX Runtime and returns one
// normalized 1024-dimension vector per input text.
func embedTexts(texts []string) ([][]float32, error) {
	modelDir, err := bgeModelPath()
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	session, err := hugot.NewORTSession(ctx, options.WithOnnxLibraryPath(onnxLibraryPath()))
	if err != nil {
		return nil, fmt.Errorf("failed to create ONNX Runtime session: %w", err)
	}
	defer session.Destroy()

	// WithNormalization L2-normalizes the pooled output, which bge models
	// require so that cosine similarity reduces to a dot product
	pipeline, err := hugot.NewPipeline(session, hugot.FeatureExtractionConfig{
		ModelPath: modelDir,
		Name:      "bge-large-en-v1.5",
		Options:   []hugot.FeatureExtractionOption{pipelines.WithNormalization()},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create embedding pipeline: %w", err)
	}

	result, err := pipeline.RunPipeline(ctx, texts)
	if err != nil {
		return nil, fmt.Errorf("failed to run embedding pipeline: %w", err)
	}
	return result.Embeddings, nil
}

// vectorEmbedMemory reads memory.json, embeds every fact across all
// categories, and writes the resulting vectors to memory_embeddings.json in
// the current directory.
func vectorEmbedMemory() error {
	raw, err := os.ReadFile("memory.json")
	if err != nil {
		return fmt.Errorf("failed to read the memory file: %w", err)
	}

	var memory map[string][]string
	if err := json.Unmarshal(raw, &memory); err != nil {
		return fmt.Errorf("failed to unmarshal the memory file: %w", err)
	}

	// flatten the per-category lists into one batch so the model runs once
	var facts []embeddedFact
	var inputs []string
	for _, category := range memoryCategories {
		for _, text := range memory[category] {
			facts = append(facts, embeddedFact{Category: category, Text: text})
			inputs = append(inputs, text)
		}
	}
	if len(inputs) == 0 {
		return fmt.Errorf("memory.json contains no facts to embed")
	}

	embeddings, err := embedTexts(inputs)
	if err != nil {
		return err
	}
	if len(embeddings) != len(facts) {
		return fmt.Errorf("expected %d embeddings, got %d", len(facts), len(embeddings))
	}
	// embeddings come back in input order, so index i pairs vector with fact
	for i := range facts {
		facts[i].Embedding = embeddings[i]
	}

	out, err := json.MarshalIndent(facts, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal embeddings: %w", err)
	}
	if err := os.WriteFile("memory_embeddings.json", out, 0o644); err != nil {
		return fmt.Errorf("failed to write memory_embeddings.json: %w", err)
	}

	fmt.Printf("Embedded %d facts (%d dimensions each) into memory_embeddings.json\n", len(facts), len(embeddings[0]))
	return nil
}

// embeddingsStale reports whether memory_embeddings.json is missing or older
// than memory.json (modification times decide staleness). ensureEmbeddings
// uses it to re-embed at session start; the review records it per verdict,
// because a mid-session memory.json edit leaves retrieval serving the
// previous rulebook until the next re-embed.
func embeddingsStale() bool {
	memoryInfo, err := os.Stat("memory.json")
	if err != nil {
		return false // no rulebook, nothing to be stale against
	}
	embeddingsInfo, err := os.Stat("memory_embeddings.json")
	if err != nil {
		return true
	}
	return embeddingsInfo.ModTime().Before(memoryInfo.ModTime())
}

// ensureEmbeddings brings memory_embeddings.json in sync with memory.json,
// re-embedding when the embeddings file is stale. runSupervised calls this on
// session start so engineers never have to run the embed command by hand. It
// reports whether it actually re-embedded — a successful embed also proves
// the embedding backend works.
func ensureEmbeddings() (bool, error) {
	if _, err := os.Stat("memory.json"); err != nil {
		return false, fmt.Errorf("no memory.json in this directory: %w", err)
	}
	if !embeddingsStale() {
		return false, nil // embeddings are at least as new as the memory file
	}

	fmt.Println("Bailiff: memory has changed, re-embedding...")
	if err := vectorEmbedMemory(); err != nil {
		return false, err
	}
	return true, nil
}

// embedCmd exposes vectorEmbedMemory as the `bailiff embed` subcommand.
var embedCmd = &cobra.Command{
	Use:   "embed",
	Short: "Vector embed memory.json locally using bge-large-en-v1.5",
	RunE: func(cmd *cobra.Command, args []string) error {
		return vectorEmbedMemory()
	},
}

func init() {
	rootCmd.AddCommand(embedCmd)
}

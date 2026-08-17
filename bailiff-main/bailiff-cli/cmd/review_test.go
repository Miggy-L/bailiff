package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The post-tool recorder captures every write the agent makes, including ones
// outside the project (Claude Code writes its own memory files under
// ~/.claude during a turn). Those must not reach the review: they are not
// project changes, and git rejects out-of-repository pathspecs, which would
// fail the whole review (observed live: every review of a turn that also
// wrote a memory file exited fail-open with git status 128).
func TestRecordedChangesKeepsOnlyProjectFiles(t *testing.T) {
	projectDir := t.TempDir()
	outsideDir := t.TempDir()
	t.Chdir(projectDir)

	inside := filepath.Join(projectDir, "app.go")
	nested := filepath.Join(projectDir, "app", "utils.py")
	outside := filepath.Join(outsideDir, "memory.md")
	deleted := filepath.Join(projectDir, "gone.go")
	for _, path := range []string{inside, nested, outside} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.MkdirAll(filepath.Dir(sessionChangesFile), 0o755); err != nil {
		t.Fatal(err)
	}
	recorded := inside + "\n" + outside + "\n" + nested + "\n" + deleted + "\n" + inside + "\n"
	if err := os.WriteFile(sessionChangesFile, []byte(recorded), 0o644); err != nil {
		t.Fatal(err)
	}

	files := recordedChanges()
	if len(files) != 2 || files[0] != inside || files[1] != nested {
		t.Fatalf("want only the existing in-project files, in first-touched order; got %v", files)
	}
}

func TestQueryFromDiff(t *testing.T) {
	diff := "diff --git a/x.go b/x.go\nindex 123..456 100644\n--- a/x.go\n+++ b/x.go\n@@ -1,2 +1,2 @@\n-func oldName() {}\n+func newName() {}\n\n--- new file: app/utils.py ---\ndef formatAssetName():\n"
	got := queryFromDiff(diff)
	for _, banned := range []string{"diff --git", "index 123", "new file:", "@@", "+++"} {
		if strings.Contains(got, banned) {
			t.Fatalf("diff machinery %q leaked into query:\n%s", banned, got)
		}
	}
	for _, want := range []string{"func oldName() {}", "func newName() {}", "def formatAssetName():"} {
		if !strings.Contains(got, want) {
			t.Fatalf("code line %q missing from query:\n%s", want, got)
		}
	}
}

func TestIsCleanVerdict(t *testing.T) {
	clean := []string{
		"CLEAN",
		"```\nCLEAN\n```",
		"I will run the project's tests via pytest to verify.\nCLEAN",
	}
	for _, v := range clean {
		if !isCleanVerdict(v) {
			t.Fatalf("expected clean: %q", v)
		}
	}
	dirty := []string{
		"",
		"a.go: rule: violation",
		"CLEAN is not what this is\na.go: rule: violation",
		"a.go: rule: uses camelCase\nb.go: rule: missing docstring",
	}
	for _, v := range dirty {
		if isCleanVerdict(v) {
			t.Fatalf("expected not clean: %q", v)
		}
	}
}

func TestAllMemoryFacts(t *testing.T) {
	t.Chdir(t.TempDir())
	if got := allMemoryFacts(); got != nil {
		t.Fatalf("no memory.json must yield nil, got %v", got)
	}
	memory := `{"personal":["p1"],"team":["t1","t2"],"codebase":[],"architectural":["a1"]}`
	if err := os.WriteFile("memory.json", []byte(memory), 0o644); err != nil {
		t.Fatal(err)
	}
	got := allMemoryFacts()
	if len(got) != 4 {
		t.Fatalf("expected 4 facts, got %v", got)
	}
	// category order is fixed: personal, team, codebase, architectural
	if got[0].Category != "personal" || got[1].Text != "t1" || got[3].Category != "architectural" {
		t.Fatalf("wrong order: %v", got)
	}
}

// The review's rulebook-version evidence: the recorded memory.json hash is
// only honest if a retrieval served from outdated embeddings is flagged.
// Modification times are set explicitly — same-second writes would make the
// comparison flaky.
func TestEmbeddingsStale(t *testing.T) {
	t.Chdir(t.TempDir())
	if embeddingsStale() {
		t.Fatal("no memory.json: nothing to be stale against")
	}
	if err := os.WriteFile("memory.json", []byte(`{"team":["t1"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if !embeddingsStale() {
		t.Fatal("memory.json without embeddings must read as stale")
	}
	if err := os.WriteFile("memory_embeddings.json", []byte(`[]`), 0o644); err != nil {
		t.Fatal(err)
	}
	base := time.Now().Add(-time.Hour)
	if err := os.Chtimes("memory.json", base, base); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes("memory_embeddings.json", base.Add(time.Minute), base.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if embeddingsStale() {
		t.Fatal("embeddings newer than memory.json are not stale")
	}
	if err := os.Chtimes("memory.json", base.Add(2*time.Minute), base.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !embeddingsStale() {
		t.Fatal("a memory.json edit after the embed must read as stale")
	}
}

func TestBlockedStopMarkerLifecycle(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.MkdirAll(filepath.Dir(blockedStopMarker), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blockedStopMarker, []byte("t\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	clearSessionChanges()
	if _, err := os.Stat(blockedStopMarker); !os.IsNotExist(err) {
		t.Fatal("clearing turn state must remove the blocked-stop marker")
	}
}

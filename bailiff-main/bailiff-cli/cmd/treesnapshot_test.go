package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// initTestRepo creates a git repository in a temp dir, chdirs into it, and
// commits committed.go so the tree has a HEAD to diff against.
func initTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	t.Chdir(dir)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init")
	git("config", "user.email", "test@example.com")
	git("config", "user.name", "test")
	if err := os.WriteFile("committed.go", []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-m", "init")
	return dir
}

// The core of the shell-edit fix: changes made after the baseline — however
// they were made — are reported; the engineer's pre-existing dirty state and
// bailiff's own .bailiff files are not.
func TestSnapshotCatchesPostBaselineChanges(t *testing.T) {
	dir := initTestRepo(t)

	// the engineer's own uncommitted work, dirty before the turn starts
	preexisting := filepath.Join(dir, "preexisting.go")
	if err := os.WriteFile(preexisting, []byte("engineer wip\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	writeTreeSnapshot()
	if got := snapshotChanges(); got != nil {
		t.Fatalf("nothing changed since the baseline, got %v", got)
	}

	// simulate a turn's shell edits: modify a tracked file, create a file in a
	// new directory, and write bailiff session state
	committed := filepath.Join(dir, "committed.go")
	if err := os.WriteFile(committed, []byte("package main // sed happened\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	generated := filepath.Join(dir, "gen", "generated.go")
	if err := os.MkdirAll(filepath.Dir(generated), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(generated, []byte("package gen\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".bailiff", "audit-log.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got := snapshotChanges()
	if len(got) != 2 || got[0] != committed || got[1] != generated {
		t.Fatalf("want exactly the post-baseline changes [%s %s], got %v", committed, generated, got)
	}
}

// A file that was already dirty at baseline still counts when it changes
// again during the turn: dirty-at-start must not become a free pass.
func TestSnapshotCatchesReModifiedDirtyFile(t *testing.T) {
	dir := initTestRepo(t)
	dirty := filepath.Join(dir, "dirty.go")
	if err := os.WriteFile(dirty, []byte("engineer version\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeTreeSnapshot()
	if err := os.WriteFile(dirty, []byte("agent version\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := snapshotChanges(); len(got) != 1 || got[0] != dirty {
		t.Fatalf("want the re-modified file [%s], got %v", dirty, got)
	}
}

func TestSnapshotCatchesDeletion(t *testing.T) {
	dir := initTestRepo(t)
	writeTreeSnapshot()
	committed := filepath.Join(dir, "committed.go")
	if err := os.Remove(committed); err != nil {
		t.Fatal(err)
	}
	if got := snapshotChanges(); len(got) != 1 || got[0] != committed {
		t.Fatalf("want the deleted file [%s], got %v", committed, got)
	}
}

// Without a baseline the detector must stand down entirely: reporting the
// whole dirty set would attribute the engineer's pre-existing changes to the
// agent.
func TestSnapshotChangesWithoutBaselineIsNil(t *testing.T) {
	dir := initTestRepo(t)
	if err := os.WriteFile(filepath.Join(dir, "dirty.go"), []byte("wip\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := snapshotChanges(); got != nil {
		t.Fatalf("no baseline must yield nil, got %v", got)
	}
}

// Outside a git repository writeTreeSnapshot must remove any stale baseline
// so the detector stands down rather than diffing against another tree.
func TestSnapshotOutsideGitRepoStandsDown(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.MkdirAll(filepath.Dir(treeSnapshotFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(treeSnapshotFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeTreeSnapshot()
	if _, err := os.Stat(treeSnapshotFile); !os.IsNotExist(err) {
		t.Fatal("a baseline that cannot be recomputed must be removed, not left stale")
	}
	if got := snapshotChanges(); got != nil {
		t.Fatalf("want nil outside a git repository, got %v", got)
	}
}

// turnFiles merges the recorder and the snapshot without duplicating a file
// both detectors saw, keeping the recorder's first-touched order up front.
func TestTurnFilesUnionsRecorderAndSnapshot(t *testing.T) {
	dir := initTestRepo(t)
	writeTreeSnapshot()

	// touched via an edit tool (recorded) AND changed on disk (snapshot)
	both := filepath.Join(dir, "committed.go")
	if err := os.WriteFile(both, []byte("package main // edited\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// changed on disk only, as a shell edit would be
	shellOnly := filepath.Join(dir, "shell.go")
	if err := os.WriteFile(shellOnly, []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(sessionChangesFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sessionChangesFile, []byte(both+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got := turnFiles()
	if len(got) != 2 || got[0] != both || got[1] != shellOnly {
		t.Fatalf("want deduplicated union [%s %s], got %v", both, shellOnly, got)
	}
}

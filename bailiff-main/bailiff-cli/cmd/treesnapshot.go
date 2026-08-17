package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// treeSnapshotFile is the turn-start baseline of the working tree: a map from
// absolute path to content fingerprint for every project file that already
// differed from HEAD (or was untracked) when the turn began. The post-tool
// recorder only sees the agent's own edit tools — a file changed through a
// shell command (sed, go fmt, a generator, a redirect) never fires that hook —
// so the review compares the tree against this baseline to catch those
// changes too. The baseline is written at session start, refreshed on every
// prompt submit (so an engineer's own edits between turns are not attributed
// to the agent), and again when a review clears the turn.
const treeSnapshotFile = ".bailiff/tree-snapshot.json"

// maxFingerprintBytes bounds how much of a file is read for fingerprinting.
// Beyond it, size+mtime stand in for a content hash: a multi-gigabyte
// untracked artifact should not make every turn's review re-read it.
const maxFingerprintBytes = 8 << 20

// fileFingerprint reduces one file to a comparable string: the SHA-256 of its
// content, or a metadata stand-in for oversized files, or "absent" for a path
// that no longer exists (a deletion is a change worth reviewing).
func fileFingerprint(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return "absent"
	}
	if info.Size() > maxFingerprintBytes {
		return fmt.Sprintf("meta:%d:%d", info.Size(), info.ModTime().UnixNano())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "absent"
	}
	return sha256Hex(raw)
}

// dirtyFiles maps every project file that differs from HEAD — tracked changes
// staged or not, and untracked files — to its fingerprint. Paths outside the
// project directory (the repo may be larger than the supervised project) and
// bailiff's own .bailiff state (whose audit log grows every turn and must
// never review itself) are excluded. Paths come back absolute and
// symlink-resolved, matching the canonical form the recorder filter uses.
func dirtyFiles() (map[string]string, error) {
	projectDir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(projectDir); err == nil {
		projectDir = resolved
	}
	top, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return nil, fmt.Errorf("git rev-parse failed (is this a git repository?): %w", err)
	}
	repoRoot := strings.TrimSpace(string(top))
	if resolved, err := filepath.EvalSymlinks(repoRoot); err == nil {
		repoRoot = resolved
	}
	// -uall lists files inside untracked directories individually, so a whole
	// directory created by a shell command still yields per-file fingerprints
	status, err := exec.Command("git", "status", "--porcelain", "-z", "-uall").Output()
	if err != nil {
		return nil, fmt.Errorf("git status failed: %w", err)
	}

	sep := string(os.PathSeparator)
	bailiffDir := filepath.Join(projectDir, ".bailiff")
	files := map[string]string{}
	tokens := strings.Split(string(status), "\x00")
	for i := 0; i < len(tokens); i++ {
		entry := tokens[i]
		if len(entry) < 4 {
			continue
		}
		xy, path := entry[:2], entry[3:]
		// a rename/copy entry carries the origin path as the next token; the
		// entry's own path is the current one, which is what gets fingerprinted
		if strings.ContainsAny(xy, "RC") {
			i++
		}
		abs := filepath.Join(repoRoot, path)
		if resolved, err := filepath.EvalSymlinks(abs); err == nil {
			abs = resolved
		}
		if !strings.HasPrefix(abs, projectDir+sep) {
			continue
		}
		if abs == bailiffDir || strings.HasPrefix(abs, bailiffDir+sep) {
			continue
		}
		files[abs] = fileFingerprint(abs)
	}
	return files, nil
}

// writeTreeSnapshot records the current dirty set as the baseline the next
// review diffs against. Best-effort like every hook-path write — but when no
// baseline can be computed (not a git repository, git missing) any stale
// snapshot is removed rather than left behind, so snapshotChanges stands down
// instead of comparing against another turn's tree.
func writeTreeSnapshot() {
	files, err := dirtyFiles()
	if err != nil {
		_ = os.Remove(treeSnapshotFile)
		return
	}
	raw, err := json.Marshal(files)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(treeSnapshotFile), 0o755); err != nil {
		return
	}
	_ = os.WriteFile(treeSnapshotFile, raw, 0o644)
}

// snapshotChanges returns the project files whose content diverged from the
// turn-start baseline — new, modified, or deleted since the snapshot, however
// the change was made. Sorted for a deterministic audit record. Fails open to
// nil (recorder-only review, the pre-snapshot behavior) when there is no
// baseline or the tree cannot be read: with no turn-start record, reporting
// the whole dirty set would attribute the engineer's own pre-existing changes
// to the agent.
func snapshotChanges() []string {
	raw, err := os.ReadFile(treeSnapshotFile)
	if err != nil {
		return nil
	}
	var baseline map[string]string
	if json.Unmarshal(raw, &baseline) != nil {
		return nil
	}
	current, err := dirtyFiles()
	if err != nil {
		return nil
	}
	var changed []string
	for path, fingerprint := range current {
		if baseline[path] != fingerprint {
			changed = append(changed, path)
		}
	}
	// a baseline file absent from the current dirty set was reverted to HEAD:
	// no diff exists for the judge, so it is deliberately not reported
	sort.Strings(changed)
	return changed
}

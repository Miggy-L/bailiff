package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/audit"
	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/evidence"
	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/hubwire"
)

// store is the hub's file-backed project storage. Each project gets one
// directory under dataDir:
//
//	<slug>/audit-log.jsonl   the pushed lines, verbatim, append-only
//	<slug>/meta.json         project name, push mode, last sync time
//	<slug>/anchors.jsonl     one line per push: the head hash the client
//	                         anchored, with the server's own timestamp
//
// Flat files over a database on purpose: the stored trail keeps exactly the
// format the CLI writes and `bailiff audit verify` checks, so an assessor
// can lift a project's audit-log.jsonl off the hub and verify it with the
// same tooling — the hub adds a witness, not a translation. Sequence and
// head-of-chain state are always derived from the stored log itself, never
// cached in meta.json, so there is no counter to drift out of sync with the
// bytes on disk.
type store struct {
	dataDir string
	mu      sync.Mutex
}

// projectMeta is the per-project sidecar: identity and push mode, fixed at
// first push, plus the last sync time for the fleet view.
type projectMeta struct {
	Project  string `json:"project"`
	Mode     string `json:"mode"`
	LastSync string `json:"last_sync"`
}

// anchor is one anchors.jsonl line: the external witness record. Time is the
// SERVER's clock — the point of anchoring is a timestamp the pushing machine
// cannot backdate.
type anchor struct {
	Time     string `json:"time"`
	Seq      int    `json:"seq"`
	HeadHash string `json:"head_hash"`
}

// slugify reduces a project name to a directory-safe key: lowercase
// [a-z0-9_-], everything else folded to '-'. Dots fold too, so no name can
// produce a ".." path component. Distinct names can collide on a slug;
// appendPush refuses the second name rather than silently merging trails.
func slugify(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "project"
	}
	return slug
}

func (s *store) projectDir(slug string) string {
	return filepath.Join(s.dataDir, slug)
}

// readMeta loads a project's sidecar; ok is false for an unknown project.
func (s *store) readMeta(slug string) (projectMeta, bool) {
	raw, err := os.ReadFile(filepath.Join(s.projectDir(slug), "meta.json"))
	if err != nil {
		return projectMeta{}, false
	}
	var meta projectMeta
	if json.Unmarshal(raw, &meta) != nil {
		return projectMeta{}, false
	}
	return meta, true
}

// storedTail derives the project's chain position from the stored log
// itself: the last line's seq and its hash (what the next pushed line must
// chain onto). A missing or empty log is position zero.
func (s *store) storedTail(slug string) (lastSeq int, headHash string) {
	lines := s.readLogLines(slug)
	if len(lines) == 0 {
		return 0, audit.GenesisPrevHash
	}
	last := lines[len(lines)-1]
	var entry audit.Entry
	_ = json.Unmarshal(last, &entry)
	return entry.Seq, audit.SHA256Hex(last)
}

// readLogLines returns the project's stored audit lines in file order.
func (s *store) readLogLines(slug string) [][]byte {
	raw, err := os.ReadFile(filepath.Join(s.projectDir(slug), "audit-log.jsonl"))
	if err != nil {
		return nil
	}
	var lines [][]byte
	for line := range bytes.SplitSeq(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) > 0 {
			lines = append(lines, line)
		}
	}
	return lines
}

// pushError is a store rejection the API layer maps to an HTTP status.
type pushError struct {
	status  int // http.StatusConflict or http.StatusBadRequest
	lastSeq int // populated for conflicts, so the client can resync
	msg     string
}

func (e *pushError) Error() string { return e.msg }

// appendPush validates one push batch against the stored trail and appends
// it. Full-mode batches are chain-verified line by line — each line must
// carry the right seq and the hash of the line before it, and the resulting
// head must equal the head the client claims, so a tampered or reordered
// batch never lands on disk. Metadata-mode lines are re-serializations whose
// hashes cannot bind, so only seq continuity is checked and the trail is
// permanently marked unverified by its mode. Every accepted push appends an
// anchor record stamped with the server's clock.
func (s *store) appendPush(req hubwire.PushRequest) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	slug := slugify(req.Project)
	meta, exists := s.readMeta(slug)
	if exists && meta.Project != req.Project {
		return 0, &pushError{status: 400, msg: fmt.Sprintf("project name collision: %q and %q share the storage key %q — set distinct hub.project names", meta.Project, req.Project, slug)}
	}
	if exists && meta.Mode != req.Mode {
		return 0, &pushError{status: 400, msg: fmt.Sprintf("project %q was created with mode %q; a mode change needs a new project name (or remove the stored project)", req.Project, meta.Mode)}
	}

	lastSeq, headHash := s.storedTail(slug)
	if req.FromSeq != lastSeq+1 {
		return 0, &pushError{status: 409, lastSeq: lastSeq, msg: fmt.Sprintf("push starts at seq %d but the stored trail is at seq %d", req.FromSeq, lastSeq)}
	}

	expectedPrev := headHash
	seq := lastSeq
	for _, line := range req.Lines {
		seq++
		if req.Mode == hubwire.ModeFull {
			_, next, err := audit.VerifyLine([]byte(line), seq, expectedPrev)
			if err != nil {
				return 0, &pushError{status: 400, msg: err.Error()}
			}
			expectedPrev = next
			continue
		}
		// metadata mode: hashes cannot bind redacted bytes; hold the line to
		// being parseable and in sequence so the stored trail stays readable
		var entry audit.Entry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return 0, &pushError{status: 400, msg: fmt.Sprintf("line for seq %d is not valid JSON: %v", seq, err)}
		}
		if entry.Seq != seq {
			return 0, &pushError{status: 400, msg: fmt.Sprintf("line carries seq %d, expected %d", entry.Seq, seq)}
		}
	}
	if req.Mode == hubwire.ModeFull && expectedPrev != req.HeadHash {
		return 0, &pushError{status: 400, msg: fmt.Sprintf("client claims head hash %s but the pushed chain ends at %s", req.HeadHash, expectedPrev)}
	}

	if err := os.MkdirAll(s.projectDir(slug), 0o755); err != nil {
		return 0, &pushError{status: 500, msg: err.Error()}
	}
	var batch bytes.Buffer
	for _, line := range req.Lines {
		batch.WriteString(line)
		batch.WriteByte('\n')
	}
	if err := appendFile(filepath.Join(s.projectDir(slug), "audit-log.jsonl"), batch.Bytes()); err != nil {
		return 0, &pushError{status: 500, msg: err.Error()}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	anchorLine, _ := json.Marshal(anchor{Time: now, Seq: seq, HeadHash: req.HeadHash})
	// the anchor and meta are witness bookkeeping around the already-durable
	// log; a failed write here costs a record, never the trail
	_ = appendFile(filepath.Join(s.projectDir(slug), "anchors.jsonl"), append(anchorLine, '\n'))
	metaRaw, _ := json.Marshal(projectMeta{Project: req.Project, Mode: req.Mode, LastSync: now})
	_ = os.WriteFile(filepath.Join(s.projectDir(slug), "meta.json"), metaRaw, 0o644)

	return seq, nil
}

// appendFile appends data to path, creating it if needed.
func appendFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(data)
	return err
}

// countAnchors returns how many pushes have anchored this trail.
func (s *store) countAnchors(slug string) int {
	raw, err := os.ReadFile(filepath.Join(s.projectDir(slug), "anchors.jsonl"))
	if err != nil {
		return 0
	}
	return bytes.Count(raw, []byte("\n"))
}

// readAnchors returns the trail's witness records in push order, for the
// evidence export.
func (s *store) readAnchors(slug string) []evidence.Anchor {
	raw, err := os.ReadFile(filepath.Join(s.projectDir(slug), "anchors.jsonl"))
	if err != nil {
		return nil
	}
	var out []evidence.Anchor
	for line := range bytes.SplitSeq(raw, []byte("\n")) {
		var a evidence.Anchor
		if len(bytes.TrimSpace(line)) > 0 && json.Unmarshal(line, &a) == nil {
			out = append(out, a)
		}
	}
	return out
}

// slugs lists every stored project's storage key, sorted by directory name.
func (s *store) slugs() []string {
	dirs, err := os.ReadDir(s.dataDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, d := range dirs {
		if d.IsDir() {
			if _, ok := s.readMeta(d.Name()); ok {
				out = append(out, d.Name())
			}
		}
	}
	return out
}

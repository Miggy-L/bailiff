// Package audit defines bailiff's hash-chained audit trail: the entry
// format, the chain rules, and chain verification. It is shared by the CLI
// (which writes and verifies the local log) and the hub server (which
// re-verifies pushed entries and anchors chain heads), and deliberately
// depends on nothing beyond the standard library so the server builds
// without the CLI's CGO embedding stack.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// GenesisPrevHash is the prev_hash of the first entry in a fresh log.
const GenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is one line of the audit log. Kind determines which of the optional
// field groups are populated.
type Entry struct {
	Seq      int    `json:"seq"`
	Time     string `json:"time"`
	Kind     string `json:"kind"` // session_start | edit | review | egress_denied
	PrevHash string `json:"prev_hash"`

	// session_start: what was supervising, with what inputs, run by whom.
	// AgentMemory records what was done about the agent's own persistent
	// memory, so the trail can prove (or honestly deny) that memory.json was
	// the only rulebook in play.
	Agent          string `json:"agent,omitempty"`
	User           string `json:"user,omitempty"`
	AgentMemory    string `json:"agent_memory,omitempty"`
	JudgeModel     string `json:"judge_model,omitempty"`
	BailiffVersion string `json:"bailiff_version,omitempty"`
	MemorySetHash  string `json:"memory_set_hash,omitempty"`
	Enrichment     string `json:"enrichment,omitempty"`
	// endpoint policy in force for the session's model calls: the SHA-256 of
	// .bailiff/config.json (reproducible with sha256sum against the
	// distributed file), the names of the env vars applied (names only —
	// values may hold gateway credentials and never enter the log), the
	// egress mode, and which judge backend produces verdicts. EgressMode is
	// also what the deleted-config tripwire reads back: a missing config file
	// after an enforcing session refuses to launch.
	ConfigHash   string   `json:"config_hash,omitempty"`
	EndpointEnv  []string `json:"endpoint_env,omitempty"`
	EgressMode   string   `json:"egress_mode,omitempty"`
	JudgeBackend string   `json:"judge_backend,omitempty"`
	// Fips140 records the crypto module state this session's hashes were
	// computed under — actual runtime state, so the trail attests rather
	// than assumes.
	Fips140 string `json:"fips140,omitempty"`

	// edit: one file the post-tool recorder captured
	File string `json:"file,omitempty"`

	// egress_denied: bailiff's own HTTP client refused a dial; Detail names
	// the refused host. Written best-effort from the dialer.

	// review: one end-of-turn verdict, clean or not. Query is the head of the
	// retrieval query the rules were selected with — without it, a review
	// that retrieved the wrong rules cannot be diagnosed from the trail.
	// MemorySetHash (shared with session_start above) reappears on review
	// entries as the rulebook version each verdict was judged under —
	// memory.json can change mid-session, so the session_start hash alone
	// cannot bind a verdict to its rules. RulebookStale marks a retrieval
	// served from embeddings older than memory.json: the recorded hash names
	// the rulebook in force, but the retrieved rules may predate it.
	Files         []string `json:"files,omitempty"`
	Query         string   `json:"query,omitempty"`
	Rules         []string `json:"rules,omitempty"`
	RulebookStale bool     `json:"rulebook_stale,omitempty"`
	Verdict       string   `json:"verdict,omitempty"`
	Result        string   `json:"result,omitempty"` // clean | violations_blocked | loop_cap_release | no_changes | empty_diff | no_relevant_rules | error
	Detail        string   `json:"detail,omitempty"`
}

// SHA256Hex returns the hex SHA-256 of raw bytes. The audit chain hashes each
// log line as written (not a re-serialization) so verification is independent
// of JSON field ordering; the memory-set and config fingerprints use the same
// form so an auditor can reproduce them with sha256sum.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// VerifyLine checks one raw log line against the chain position it claims:
// seq is the sequence number this line must carry and expectedPrev the hash
// of the line before it (GenesisPrevHash for the first). It returns the
// parsed entry and the hash the NEXT line must chain onto. This is the single
// chain rule, shared by full-log walks and the hub server's incremental
// verification of pushed lines.
func VerifyLine(line []byte, seq int, expectedPrev string) (Entry, string, error) {
	var entry Entry
	if err := json.Unmarshal(line, &entry); err != nil {
		return entry, "", fmt.Errorf("chain broken at line %d: entry is not valid JSON: %w", seq, err)
	}
	if entry.PrevHash != expectedPrev {
		return entry, "", fmt.Errorf("chain broken at line %d: prev_hash %s does not match hash of preceding entry %s (log tampered with or truncated)", seq, entry.PrevHash, expectedPrev)
	}
	if entry.Seq != seq {
		return entry, "", fmt.Errorf("chain broken at line %d: seq %d, expected %d (entries missing or reordered)", seq, entry.Seq, seq)
	}
	return entry, SHA256Hex(line), nil
}

// Walk scans a whole log, recomputing every line's hash and checking each
// entry's prev_hash and seq against it. It returns the entries parsed before
// any break, plus the chain error — nil when the whole log is intact.
func Walk(r io.Reader) ([]Entry, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 1024*1024), 1024*1024)
	expectedPrev := GenesisPrevHash
	var entries []Entry
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		entry, next, err := VerifyLine(scanner.Bytes(), lineNo, expectedPrev)
		if err != nil {
			return entries, err
		}
		expectedPrev = next
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return entries, fmt.Errorf("failed to read audit log: %w", err)
	}
	return entries, nil
}

// IsCleanVerdict reports whether a judge declared a diff clean. The judge
// prompt asks for exactly "CLEAN", but judges wrap it — haiku in code fences,
// gemini behind tool-use narration — so CLEAN is accepted as the first or
// last meaningful line of the verdict.
func IsCleanVerdict(verdict string) bool {
	var meaningful []string
	for line := range strings.SplitSeq(verdict, "\n") {
		line = strings.Trim(strings.TrimSpace(line), "`")
		if line != "" {
			meaningful = append(meaningful, line)
		}
	}
	if len(meaningful) == 0 {
		return false
	}
	return meaningful[0] == "CLEAN" || meaningful[len(meaningful)-1] == "CLEAN"
}

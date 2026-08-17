package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/audit"
	"github.com/gofrs/flock"
	"github.com/spf13/cobra"
)

// auditLogFile is bailiff's audit trail: append-only JSONL where every entry
// carries the SHA-256 of the previous entry's raw line, forming a hash chain.
// Any edit, deletion, or reordering of past entries breaks the chain, which
// `bailiff audit verify` detects. It records whole sessions — session starts,
// every recorded edit, and every review verdict including clean passes —
// because a trail that only shows catches proves nothing about the turns
// where nothing was flagged.
const auditLogFile = ".bailiff/audit-log.jsonl"

// auditLockFile serializes appends across concurrent hook processes, so two
// hooks can never both chain onto the same previous entry.
const auditLockFile = ".bailiff/audit-log.lock"

// genesisPrevHash is the prev_hash of the first entry in a fresh log.
const genesisPrevHash = audit.GenesisPrevHash

// auditEntry is one line of the audit log — the shared audit.Entry format,
// aliased so the hook bodies and the hub server verify the same shape. Kind
// determines which of the optional field groups are populated; see the audit
// package for the field-by-field story.
type auditEntry = audit.Entry

// sha256Hex returns the hex SHA-256 of raw bytes. The audit chain hashes each
// log line as written (not a re-serialization) so verification is independent
// of JSON field ordering; the memory-set and config fingerprints use the same
// form so an auditor can reproduce them with sha256sum.
func sha256Hex(b []byte) string {
	return audit.SHA256Hex(b)
}

// readTail returns up to window bytes from the end of f, reporting whether
// anything before the window was left unread.
func readTail(f *os.File, window int64) ([]byte, bool, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	offset := max(info.Size()-window, 0)
	tail := make([]byte, info.Size()-offset)
	if _, err := f.ReadAt(tail, offset); err != nil && err != io.EOF {
		return nil, false, err
	}
	return tail, offset > 0, nil
}

// lastAuditLine returns the final line of the log, or nil for an empty log.
// It reads only a bounded tail of the file so appends stay cheap as the log
// grows; entries are far smaller than the window.
func lastAuditLine(logFile *os.File) ([]byte, error) {
	tail, _, err := readTail(logFile, 256*1024)
	if err != nil {
		return nil, err
	}
	tail = bytes.TrimRight(tail, "\n")
	if len(tail) == 0 {
		return nil, nil
	}
	if i := bytes.LastIndexByte(tail, '\n'); i >= 0 {
		tail = tail[i+1:]
	}
	return tail, nil
}

// appendAudit chains entry onto the log: it fills in seq, time, and the hash
// of the current last line, then appends under an exclusive lock. Logging is
// best-effort — a failure to log must never affect the supervised session, so
// errors are ignored.
func appendAudit(entry auditEntry) {
	if err := os.MkdirAll(filepath.Dir(auditLogFile), 0o755); err != nil {
		return
	}
	lock := flock.New(auditLockFile)
	if err := lock.Lock(); err != nil {
		return
	}
	defer lock.Unlock()

	logFile, err := os.OpenFile(auditLogFile, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return
	}
	defer logFile.Close()

	prevLine, err := lastAuditLine(logFile)
	if err != nil {
		return
	}
	entry.PrevHash = genesisPrevHash
	if prevLine != nil {
		entry.PrevHash = sha256Hex(prevLine)
		// a corrupt previous line leaves Seq at 0; verify reports it either way
		var prev auditEntry
		if json.Unmarshal(prevLine, &prev) == nil {
			entry.Seq = prev.Seq
		}
	}
	entry.Seq++
	entry.Time = time.Now().UTC().Format(time.RFC3339)

	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	if _, err := logFile.Seek(0, io.SeekEnd); err != nil {
		return
	}
	_, _ = logFile.Write(append(line, '\n'))
}

// lastSessionStart returns the most recent session_start entry, scanning the
// whole log (once, at session launch — not on the hook path). Used by the
// deleted-config tripwire; chain breaks are ignored here because a partial
// read still yields the best available answer and `audit verify` owns
// integrity reporting.
func lastSessionStart() (auditEntry, bool) {
	logFile, err := os.Open(auditLogFile)
	if err != nil {
		return auditEntry{}, false
	}
	defer logFile.Close()
	scanner := bufio.NewScanner(logFile)
	scanner.Buffer(make([]byte, 0, 1024*1024), 1024*1024)
	var last auditEntry
	found := false
	for scanner.Scan() {
		var entry auditEntry
		if json.Unmarshal(scanner.Bytes(), &entry) != nil {
			continue
		}
		if entry.Kind == "session_start" {
			last, found = entry, true
		}
	}
	_ = scanner.Err() // a truncated read still yields the best available answer
	return last, found
}

// memorySetHash fingerprints the memory set in force — recorded at session
// start and again on every review entry, so an auditor can tell exactly which
// rulebook version each verdict was judged under even when memory.json changes
// mid-session. Reproducible with sha256sum against the file. Empty when
// memory.json is unreadable.
func memorySetHash() string {
	raw, err := os.ReadFile("memory.json")
	if err != nil {
		return ""
	}
	return sha256Hex(raw)
}

// sessionUser identifies the engineer starting a session for the audit
// record: the git identity when configured (the same identity their commits
// carry), otherwise the OS username.
func sessionUser() string {
	name, _ := exec.Command("git", "config", "user.name").Output()
	email, _ := exec.Command("git", "config", "user.email").Output()
	n, e := strings.TrimSpace(string(name)), strings.TrimSpace(string(email))
	switch {
	case n != "" && e != "":
		return n + " <" + e + ">"
	case n != "":
		return n
	case e != "":
		return e
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

// bailiffVersion identifies the binary that wrote a log entry, using the VCS
// revision Go stamps into builds made inside the repository.
func bailiffVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" && len(setting.Value) >= 12 {
			return info.Main.Version + "+" + setting.Value[:12]
		}
	}
	return info.Main.Version
}

// walkAuditLog scans the log, recomputing every line's hash and checking each
// entry's prev_hash and seq against it. It returns the entries parsed before
// any break, plus the chain error — nil when the whole log is intact.
func walkAuditLog(logFile *os.File) ([]auditEntry, error) {
	return audit.Walk(logFile)
}

// verifyAuditLog exposes chain verification on the command line, reporting
// the first line where the chain breaks.
func verifyAuditLog() error {
	logFile, err := os.Open(auditLogFile)
	if err != nil {
		return fmt.Errorf("no audit log at %s: %w", auditLogFile, err)
	}
	defer logFile.Close()

	entries, err := walkAuditLog(logFile)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		fmt.Println("audit log is empty: chain trivially intact")
		return nil
	}
	// the verification pass itself runs in whatever module this binary
	// carries, so the attestation belongs on the verified line
	fmt.Printf("audit log intact: %d entries, chain verified (SHA-256, FIPS 140-3 mode: %s)\n", len(entries), fipsStatus())
	return nil
}

// auditCmd groups the audit-trail subcommands.
var auditCmd = &cobra.Command{
	Use:   "audit",
	Short: "Inspect bailiff's hash-chained audit log",
}

// auditVerifyCmd exposes chain verification as `bailiff audit verify`.
var auditVerifyCmd = &cobra.Command{
	Use:          "verify",
	Short:        "Verify the audit log's hash chain end to end",
	SilenceUsage: true, // a broken chain is a finding, not a usage error
	RunE: func(cmd *cobra.Command, args []string) error {
		return verifyAuditLog()
	},
}

func init() {
	auditCmd.AddCommand(auditVerifyCmd)
	rootCmd.AddCommand(auditCmd)
}

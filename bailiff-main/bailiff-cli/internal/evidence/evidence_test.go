package evidence

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/audit"
	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/hubwire"
)

// chainedLines marshals entries into a valid hash chain, assigning seq and
// prev_hash the way appendAudit does.
func chainedLines(t *testing.T, entries []audit.Entry) [][]byte {
	t.Helper()
	prev := audit.GenesisPrevHash
	var lines [][]byte
	for i := range entries {
		entries[i].Seq = i + 1
		entries[i].PrevHash = prev
		line, err := json.Marshal(entries[i])
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
		prev = audit.SHA256Hex(line)
	}
	return lines
}

func testTrail(t *testing.T) [][]byte {
	return chainedLines(t, []audit.Entry{
		{Time: "2026-08-10T10:00:00Z", Kind: "session_start", Agent: "claude", User: "Ada <ada@example.com>",
			MemorySetHash: "aaa", EgressMode: "enforce", JudgeBackend: "bedrock", Fips140: "on", ConfigHash: "cfg1"},
		{Time: "2026-08-10T10:05:00Z", Kind: "edit", File: "main.go"},
		{Time: "2026-08-10T10:10:00Z", Kind: "review", Result: "clean", MemorySetHash: "aaa", Verdict: "CLEAN"},
		{Time: "2026-08-10T11:00:00Z", Kind: "review", Result: "violations_blocked", MemorySetHash: "bbb",
			RulebookStale: true, Files: []string{"main.go"}, Verdict: "main.go: no-camel: uses camelCase"},
		{Time: "2026-08-10T11:05:00Z", Kind: "review", Result: "loop_cap_release", MemorySetHash: "bbb", Verdict: "CLEAN"},
		{Time: "2026-08-10T12:00:00Z", Kind: "review", Result: "clean", Verdict: "CLEAN"}, // pre-versioning entry: no hash
	})
}

func TestBuildFullTrail(t *testing.T) {
	lines := testTrail(t)
	b := Build(Params{Project: "asset-tracker", GeneratedBy: "test", Mode: hubwire.ModeFull, Lines: lines,
		Anchors: []Anchor{{Time: "2026-08-10T11:06:00Z", Seq: 5, HeadHash: "x"}}})

	if !b.Chain.Verified || b.Chain.Error != "" {
		t.Fatalf("intact chain must verify: %+v", b.Chain)
	}
	if b.Chain.Entries != 6 || b.Chain.HeadHash != audit.SHA256Hex(lines[5]) {
		t.Fatalf("wrong chain stats: %+v", b.Chain)
	}
	// the lines are the evidence: they must embed verbatim
	if len(b.AuditLog) != 6 || b.AuditLog[0] != string(lines[0]) {
		t.Fatalf("audit_log must carry the lines verbatim")
	}

	s := b.Summary
	if s.Sessions != 1 || s.Engineers != 1 || s.Edits != 1 {
		t.Fatalf("wrong activity summary: %+v", s)
	}
	if s.ReviewsClean != 2 || s.ReviewsBlocked != 1 || s.ReviewsReleased != 1 || s.ReviewsUnversioned != 1 {
		t.Fatalf("wrong review summary: %+v", s)
	}
	if s.ViolationsTotal != 1 || s.ViolationsOpen != 0 {
		t.Fatalf("the released-clean violation must count as fixed: %+v", s)
	}
	if s.LatestPosture.EgressMode != "enforce" || s.LatestPosture.ConfigHash != "cfg1" {
		t.Fatalf("posture must come from the last session_start: %+v", s.LatestPosture)
	}

	if len(b.Rulebooks) != 2 || b.Rulebooks[0].MemorySetHash != "aaa" || b.Rulebooks[1].MemorySetHash != "bbb" {
		t.Fatalf("rulebook versions must appear in first-seen order: %+v", b.Rulebooks)
	}
	aaa, bbb := b.Rulebooks[0], b.Rulebooks[1]
	if aaa.Sessions != 1 || aaa.Reviews != 1 || aaa.ReviewsClean != 1 || aaa.StaleRetrievals != 0 {
		t.Fatalf("wrong aaa aggregation: %+v", aaa)
	}
	if bbb.Reviews != 2 || bbb.ReviewsBlocked != 1 || bbb.StaleRetrievals != 1 {
		t.Fatalf("wrong bbb aggregation: %+v", bbb)
	}
	if len(b.Anchors) != 1 {
		t.Fatalf("anchors must pass through: %+v", b.Anchors)
	}
}

func TestBuildTamperedTrail(t *testing.T) {
	lines := testTrail(t)
	lines[2] = []byte(strings.Replace(string(lines[2]), `"clean"`, `"violations_blocked"`, 1))
	b := Build(Params{Project: "p", GeneratedBy: "test", Mode: hubwire.ModeFull, Lines: lines})
	if b.Chain.Verified || b.Chain.Error == "" {
		t.Fatalf("a tampered line must fail verification: %+v", b.Chain)
	}
	// a broken chain still exports its aggregates — the break itself is the finding
	if b.Summary.Sessions != 1 {
		t.Fatalf("aggregation must survive a broken chain: %+v", b.Summary)
	}
}

func TestBuildMetadataTrail(t *testing.T) {
	b := Build(Params{Project: "p", GeneratedBy: "test", Mode: hubwire.ModeMetadata, Lines: testTrail(t)})
	if b.Chain.Verified || b.Chain.Note == "" {
		t.Fatalf("metadata trails must export as honestly unverified: %+v", b.Chain)
	}
}

func TestFilename(t *testing.T) {
	name := Filename("Asset Tracker")
	if !strings.HasPrefix(name, "bailiff-evidence-asset-tracker-") || !strings.HasSuffix(name, ".json") {
		t.Fatalf("unexpected filename %q", name)
	}
}

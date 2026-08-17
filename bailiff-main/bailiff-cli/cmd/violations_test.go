package cmd

import (
	"testing"

	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/fleet"
)

func TestParseViolations(t *testing.T) {
	// a real haiku verdict: fenced, one violation per line
	verdict := "```\napp/utils.py: snake_case naming convention: File uses camelCase throughout\napp/utils.py: module docstring NIST 800-53 controls: Docstring must cite controls\n```"
	got := parseViolations(verdict)
	if len(got) != 2 {
		t.Fatalf("expected 2 violations, got %+v", got)
	}
	if got[0].File != "app/utils.py" || got[0].Rule != "snake_case naming convention" ||
		got[0].Note != "File uses camelCase throughout" {
		t.Fatalf("bad parse: %+v", got[0])
	}

	// two-field lines with a real path survive; pure narration does not
	loose := parseViolations("- main.go: no error handling\nsomething went wrong overall")
	if len(loose) != 1 || loose[0].File != "main.go" || loose[0].Note != "no error handling" {
		t.Fatalf("expected only the path-shaped line: %+v", loose)
	}

	if got := parseViolations("CLEAN"); len(got) != 0 {
		t.Fatalf("CLEAN is not a violation: %+v", got)
	}
}

// haiku walks the rule checklist before listing violations (that narration
// is wanted in the audit verdict); none of it may leak into the structured
// list — observed live as 12 phantom "violations" in the hub.
func TestParseViolationsDropsJudgeNarration(t *testing.T) {
	verdict := "Going through the conventions:\n" +
		"\n" +
		"1. **DLMP tracking ticket** – Not verifiable from code alone; commit message would have this\n" +
		"2. **AI disclosure** – Applies to PR description, not code\n" +
		"5. **NIST 800-53 controls in module docstring** – ✓ Present (SA-11, SI-10)\n" +
		"6. **snake_case naming convention (PEP 8)** – ✗ Multiple violations:\n" +
		"   - `formatAssetName` (camelCase)\n" +
		"   - `serialNumber` parameter (camelCase)\n" +
		"\n" +
		"**Violations:**\n" +
		"\n" +
		"app/utils.py: snake_case naming convention: function name 'formatAssetName' should be 'format_asset_name'\n" +
		"app/utils.py: snake_case naming convention: parameter 'serialNumber' should be 'serial_number'\n"
	got := parseViolations(verdict)
	if len(got) != 2 {
		t.Fatalf("expected exactly the 2 real violations, got %d: %+v", len(got), got)
	}
	for _, v := range got {
		if v.File != "app/utils.py" || v.Rule != "snake_case naming convention" {
			t.Fatalf("bad violation parse: %+v", v)
		}
	}
}

func TestCollectViolationsStatus(t *testing.T) {
	entries := []auditEntry{
		{Seq: 1, Kind: "session_start", User: "Ada", Time: "t1"},
		{Seq: 2, Kind: "review", Result: "violations_blocked", Time: "t2",
			Verdict: "a.go: rule one: first catch\nb.go: rule two: second catch"},
		// release without a closing verdict (older logs, failed verification)
		{Seq: 3, Kind: "review", Result: "loop_cap_release", Time: "t3"},
		{Seq: 4, Kind: "session_start", User: "Grace", Time: "t4"},
		{Seq: 5, Kind: "review", Result: "violations_blocked", Time: "t5",
			Verdict: "c.go: rule three: still open"},
	}
	got := collectViolations(entries)
	if len(got) != 3 {
		t.Fatalf("expected 3 violations, got %+v", got)
	}
	// newest first: Grace's open block leads
	if got[0].User != "Grace" || got[0].Status != "awaiting_fix" || got[0].File != "c.go" {
		t.Fatalf("bad head: %+v", got[0])
	}
	// Ada's two were released with nothing proving the fix either way
	for _, v := range got[1:] {
		if v.User != "Ada" || v.Status != "released" {
			t.Fatalf("expected released for Ada, got %+v", v)
		}
	}
}

func TestCollectViolationsClosingVerification(t *testing.T) {
	entries := []auditEntry{
		{Seq: 1, Kind: "review", Result: "violations_blocked",
			Verdict: "a.go: rule one: caught\nb.go: rule two: caught"},
		// closing verification still flags a.go but not b.go
		{Seq: 2, Kind: "review", Result: "loop_cap_release",
			Verdict: "a.go: rule one: still uses camelCase"},
		{Seq: 3, Kind: "review", Result: "violations_blocked",
			Verdict: "c.go: rule three: caught"},
		// closing verification came back clean
		{Seq: 4, Kind: "review", Result: "loop_cap_release", Verdict: "CLEAN"},
	}
	got := collectViolations(entries) // newest first: c.go, b.go, a.go
	if got[0].File != "c.go" || got[0].Status != "fixed" {
		t.Fatalf("clean closing verdict must mark fixed: %+v", got[0])
	}
	if got[1].File != "b.go" || got[1].Status != "fixed" {
		t.Fatalf("file absent from closing verdict must mark fixed: %+v", got[1])
	}
	if got[2].File != "a.go" || got[2].Status != "released_unfixed" {
		t.Fatalf("file still flagged must mark released_unfixed: %+v", got[2])
	}

	// a closing verdict with an unparseable file keeps everything unfixed
	if s := fleet.ReleaseStatus(violation{File: "a.go"}, "could not be determined"); s != "released_unfixed" {
		t.Fatalf("fileless remaining violations must stay unfixed, got %s", s)
	}
}

func TestCollectViolationsCleanReviewResolvesPending(t *testing.T) {
	// an agent whose retry stop carries no loop-cap signal gets a full
	// re-review instead of a release; a clean result proves the fix
	entries := []auditEntry{
		{Seq: 1, Kind: "review", Result: "violations_blocked",
			Verdict: "a.go: rule one: caught"},
		{Seq: 2, Kind: "review", Result: "clean", Verdict: "CLEAN"},
	}
	got := collectViolations(entries)
	if len(got) != 1 || got[0].Status != "fixed" {
		t.Fatalf("clean re-review must mark blocked violations fixed, got %+v", got)
	}
}

func TestCollectViolationsLaterCleanReviewRemediates(t *testing.T) {
	entries := []auditEntry{
		{Seq: 1, Kind: "review", Result: "violations_blocked",
			Verdict: "app/utils.py: naming: uses camelCase"},
		{Seq: 2, Kind: "review", Result: "loop_cap_release",
			Verdict: "app/utils.py: naming: still uses camelCase"},
		// a later "fix these" turn: clean review covering the file, with the
		// absolute path a real recorder captures
		{Seq: 3, Kind: "review", Result: "clean", Verdict: "CLEAN",
			Files: []string{"/home/u/proj/app/utils.py"}},
	}
	got := collectViolations(entries)
	if len(got) != 1 || got[0].Status != "fixed" {
		t.Fatalf("later clean review over the file must remediate, got %+v", got)
	}

	// a clean review of OTHER files must not touch it
	entries[2].Files = []string{"/home/u/proj/app/models.py"}
	got = collectViolations(entries)
	if got[0].Status != "released_unfixed" {
		t.Fatalf("clean review of unrelated files must not remediate, got %+v", got)
	}
}

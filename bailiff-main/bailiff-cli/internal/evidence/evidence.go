// Package evidence assembles a project's audit trail into one self-contained,
// independently verifiable JSON document — the export a compliance officer
// attaches to an assessment package. The bundle carries the raw audit lines
// verbatim (the primary evidence; everything else is derived from them and
// reproducible), the chain verification result computed at export time, and
// the aggregate views an assessor would otherwise assemble by hand: activity,
// violations and their fates, rulebook versions in force, endpoint posture.
// Shared by the local `bailiff hub` and the hosted hub server so both export
// identical bundles from identical trails; like the fleet package it depends
// only on the audit package, never on cmd.
package evidence

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/audit"
	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/fleet"
	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/hubwire"
)

// FormatVersion identifies the bundle layout for downstream verifiers.
const FormatVersion = 1

// verifyInstruction tells an assessor how to check the bundle without
// trusting the exporter: the derived sections are convenience, the lines are
// the evidence.
const verifyInstruction = "audit_log holds the trail's lines verbatim: write them to a file, one per line, and run 'bailiff audit verify', or check that each entry's prev_hash equals the SHA-256 hex of the preceding line. All other sections are derived from these lines and can be recomputed."

// Bundle is the exported document.
type Bundle struct {
	FormatVersion int    `json:"format_version"`
	Project       string `json:"project"`
	GeneratedAt   string `json:"generated_at"`
	GeneratedBy   string `json:"generated_by"`
	Verify        string `json:"verify"`

	Chain      Chain             `json:"chain"`
	Summary    Summary           `json:"summary"`
	Rulebooks  []RulebookVersion `json:"rulebook_versions"`
	Team       []fleet.Engineer  `json:"team"`
	Violations []fleet.Violation `json:"violations"`
	// Anchors are the hub server's witness records — head hashes stamped
	// with the SERVER's clock at each push, which the pushing machine cannot
	// backdate. Absent from local exports, which have no external witness.
	Anchors []Anchor `json:"anchors,omitempty"`

	AuditLog []string `json:"audit_log"`
}

// Chain is the export-time verification result over the bundled lines.
// Metadata-mode trails are re-serializations whose hashes cannot bind, so
// they export as unverified with the reason on record — the same honest cost
// the hub reports.
type Chain struct {
	Mode     string `json:"mode"` // "full" | "metadata"
	Verified bool   `json:"verified"`
	Error    string `json:"error,omitempty"`
	Note     string `json:"note,omitempty"`
	Entries  int    `json:"entries"`
	HeadHash string `json:"head_hash,omitempty"`
}

// Summary is the one-pager: what happened over the trail, in numbers.
type Summary struct {
	FirstEntry      string   `json:"first_entry,omitempty"`
	LastEntry       string   `json:"last_entry,omitempty"`
	Sessions        int      `json:"sessions"`
	Engineers       int      `json:"engineers"`
	Agents          []string `json:"agents,omitempty"`
	Edits           int      `json:"edits"`
	ReviewsClean    int      `json:"reviews_clean"`
	ReviewsBlocked  int      `json:"reviews_blocked"`
	ReviewsReleased int      `json:"reviews_released"`
	ReviewsFailOpen int      `json:"reviews_fail_open"`
	// ReviewsUnversioned counts verdicts recorded before per-review rulebook
	// hashes existed (or with no memory.json present) — verdicts the bundle
	// cannot bind to a rulebook version.
	ReviewsUnversioned int           `json:"reviews_unversioned,omitempty"`
	ViolationsTotal    int           `json:"violations_total"`
	ViolationsOpen     int           `json:"violations_open"`
	EgressDenials      int           `json:"egress_denials"`
	LatestPosture      LatestPosture `json:"latest_posture"`
}

// LatestPosture is what the most recent session_start attests was in force —
// taken from the trail itself, never from anything the exporter is told out
// of band.
type LatestPosture struct {
	Agent          string `json:"agent,omitempty"`
	AgentMemory    string `json:"agent_memory,omitempty"`
	JudgeBackend   string `json:"judge_backend,omitempty"`
	EgressMode     string `json:"egress_mode,omitempty"`
	ConfigHash     string `json:"config_hash,omitempty"`
	Fips140        string `json:"fips140,omitempty"`
	BailiffVersion string `json:"bailiff_version,omitempty"`
}

// RulebookVersion aggregates the trail's activity under one rulebook — one
// distinct memory_set_hash — so an assessor can see which rules governed
// which period and how many verdicts each version produced. StaleRetrievals
// counts reviews whose rule retrieval ran on embeddings older than this
// rulebook (flagged per-entry as rulebook_stale).
type RulebookVersion struct {
	MemorySetHash   string `json:"memory_set_hash"`
	FirstSeen       string `json:"first_seen"`
	LastSeen        string `json:"last_seen"`
	Sessions        int    `json:"sessions"`
	Reviews         int    `json:"reviews"`
	ReviewsClean    int    `json:"reviews_clean"`
	ReviewsBlocked  int    `json:"reviews_blocked"`
	StaleRetrievals int    `json:"stale_retrievals,omitempty"`
}

// Anchor mirrors the hub server's witness record.
type Anchor struct {
	Time     string `json:"time"`
	Seq      int    `json:"seq"`
	HeadHash string `json:"head_hash"`
}

// Params is everything a bundle is built from.
type Params struct {
	Project     string
	GeneratedBy string
	Mode        string // hubwire.ModeFull or hubwire.ModeMetadata
	Lines       [][]byte
	Anchors     []Anchor
}

// Build assembles the bundle. Verification runs over the given lines exactly
// as they will be embedded; aggregation parses leniently so a broken chain
// still exports (with its break on record) rather than exporting nothing.
func Build(p Params) Bundle {
	b := Bundle{
		FormatVersion: FormatVersion,
		Project:       p.Project,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		GeneratedBy:   p.GeneratedBy,
		Verify:        verifyInstruction,
		Anchors:       p.Anchors,
	}
	b.Chain, b.AuditLog = verifyLines(p.Mode, p.Lines)

	entries := parseEntries(p.Lines)
	b.Team = fleet.AggregateTeam(entries)
	b.Violations = fleet.CollectViolations(entries)
	if b.Violations == nil {
		b.Violations = []fleet.Violation{}
	}
	b.Rulebooks, b.Summary = aggregate(entries, b.Team, b.Violations)
	if b.Rulebooks == nil {
		b.Rulebooks = []RulebookVersion{}
	}
	return b
}

// verifyLines walks the chain over the lines being embedded and returns the
// verification result plus the lines as bundle strings.
func verifyLines(mode string, lines [][]byte) (Chain, []string) {
	chain := Chain{Mode: mode, Entries: len(lines)}
	bundled := make([]string, len(lines))
	expectedPrev := audit.GenesisPrevHash
	for i, line := range lines {
		bundled[i] = string(line)
		if mode != hubwire.ModeFull || chain.Error != "" {
			continue
		}
		if _, next, err := audit.VerifyLine(line, i+1, expectedPrev); err != nil {
			chain.Error = err.Error()
		} else {
			expectedPrev = next
		}
	}
	if len(lines) > 0 {
		chain.HeadHash = audit.SHA256Hex(lines[len(lines)-1])
	}
	switch {
	case mode != hubwire.ModeFull:
		chain.Note = "metadata-mode trail: lines were redacted and re-serialized at push time, so their hashes cannot bind — the chain cannot be verified from this bundle"
	case chain.Error == "":
		chain.Verified = true
	}
	return chain, bundled
}

// parseEntries decodes lines leniently for aggregation: an unparseable line
// is skipped here (it already failed verification above), never fatal.
func parseEntries(lines [][]byte) []audit.Entry {
	var entries []audit.Entry
	for _, line := range lines {
		var entry audit.Entry
		if json.Unmarshal(line, &entry) == nil {
			entries = append(entries, entry)
		}
	}
	return entries
}

// aggregate folds the parsed trail into the summary and the per-rulebook
// version table, ordered by first appearance.
func aggregate(entries []audit.Entry, team []fleet.Engineer, violations []fleet.Violation) ([]RulebookVersion, Summary) {
	s := Summary{Engineers: len(team)}
	agents := map[string]bool{}
	byHash := map[string]*RulebookVersion{}
	var order []string
	version := func(entry audit.Entry) *RulebookVersion {
		v, ok := byHash[entry.MemorySetHash]
		if !ok {
			v = &RulebookVersion{MemorySetHash: entry.MemorySetHash, FirstSeen: entry.Time}
			byHash[entry.MemorySetHash] = v
			order = append(order, entry.MemorySetHash)
		}
		v.LastSeen = entry.Time
		return v
	}

	for _, entry := range entries {
		if s.FirstEntry == "" {
			s.FirstEntry = entry.Time
		}
		s.LastEntry = entry.Time
		switch entry.Kind {
		case "session_start":
			s.Sessions++
			if entry.Agent != "" {
				agents[entry.Agent] = true
			}
			if entry.MemorySetHash != "" {
				version(entry).Sessions++
			}
		case "edit":
			s.Edits++
		case "egress_denied":
			s.EgressDenials++
		case "review":
			verdictProduced := true
			switch entry.Result {
			case "clean":
				s.ReviewsClean++
			case "violations_blocked":
				s.ReviewsBlocked++
			case "loop_cap_release":
				s.ReviewsReleased++
			case "error":
				s.ReviewsFailOpen++
			default:
				verdictProduced = false // no_changes, empty_diff, no_relevant_rules
			}
			if !verdictProduced {
				continue
			}
			if entry.MemorySetHash == "" {
				s.ReviewsUnversioned++
				continue
			}
			v := version(entry)
			v.Reviews++
			switch entry.Result {
			case "clean":
				v.ReviewsClean++
			case "violations_blocked":
				v.ReviewsBlocked++
			}
			if entry.RulebookStale {
				v.StaleRetrievals++
			}
		}
	}

	for agent := range agents {
		s.Agents = append(s.Agents, agent)
	}
	sort.Strings(s.Agents)
	s.ViolationsTotal = len(violations)
	for _, v := range violations {
		if v.Status != "fixed" {
			s.ViolationsOpen++
		}
	}
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].Kind == "session_start" {
			s.LatestPosture = LatestPosture{
				Agent:          entries[i].Agent,
				AgentMemory:    entries[i].AgentMemory,
				JudgeBackend:   entries[i].JudgeBackend,
				EgressMode:     entries[i].EgressMode,
				ConfigHash:     entries[i].ConfigHash,
				Fips140:        entries[i].Fips140,
				BailiffVersion: entries[i].BailiffVersion,
			}
			break
		}
	}

	versions := make([]RulebookVersion, 0, len(order))
	for _, hash := range order {
		versions = append(versions, *byHash[hash])
	}
	return versions, s
}

// Send writes a bundle as an HTTP attachment download, indented for the
// humans who will read it alongside the tools that will verify it. Shared so
// both hubs serve byte-identical exports.
func Send(w http.ResponseWriter, bundle Bundle) {
	out, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="`+Filename(bundle.Project)+`"`)
	_, _ = w.Write(append(out, '\n'))
}

// Filename names the download: project slug and export date, so bundles from
// different projects or days never collide in an assessor's folder.
func Filename(project string) string {
	slug := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		default:
			return '-'
		}
	}, project)
	return "bailiff-evidence-" + strings.Trim(slug, "-") + "-" + time.Now().UTC().Format("20060102") + ".json"
}

// Package fleet derives the hub's aggregate views — per-engineer activity
// and the running violation list — from an audit trail. It is shared by the
// local `bailiff hub` and the hosted hub server, so both render identical
// numbers from identical entries, and depends only on the audit package so
// the server builds without the CLI's CGO embedding stack.
package fleet

import (
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/audit"
)

// Engineer aggregates one engineer's supervised activity from the audit log.
// Edits and review verdicts are attributed to the engineer whose
// session_start most recently precedes them in the log; entries written
// before session_start recorded identity fall under "unknown".
type Engineer struct {
	User            string   `json:"user"`
	Sessions        int      `json:"sessions"`
	Agents          []string `json:"agents"`
	LastSession     string   `json:"last_session"`
	Edits           int      `json:"edits"`
	ReviewsClean    int      `json:"reviews_clean"`
	ReviewsBlocked  int      `json:"reviews_blocked"`
	ReviewsFailOpen int      `json:"reviews_fail_open"`
}

// AggregateTeam folds the audit trail into per-engineer activity, most
// recently active first.
func AggregateTeam(entries []audit.Entry) []Engineer {
	byUser := map[string]*Engineer{}
	engineer := func(user string) *Engineer {
		if user == "" {
			user = "unknown"
		}
		if e, ok := byUser[user]; ok {
			return e
		}
		e := &Engineer{User: user}
		byUser[user] = e
		return e
	}

	var current *Engineer
	agents := map[string]map[string]bool{}
	for _, entry := range entries {
		switch entry.Kind {
		case "session_start":
			current = engineer(entry.User)
			current.Sessions++
			current.LastSession = entry.Time
			if agents[current.User] == nil {
				agents[current.User] = map[string]bool{}
			}
			if entry.Agent != "" {
				agents[current.User][entry.Agent] = true
			}
		case "edit":
			if current == nil {
				current = engineer("")
			}
			current.Edits++
		case "review":
			if current == nil {
				current = engineer("")
			}
			switch entry.Result {
			case "clean":
				current.ReviewsClean++
			case "violations_blocked":
				current.ReviewsBlocked++
			case "error":
				current.ReviewsFailOpen++
			}
		}
	}

	team := make([]Engineer, 0, len(byUser))
	for _, e := range byUser {
		for agent := range agents[e.User] {
			e.Agents = append(e.Agents, agent)
		}
		sort.Strings(e.Agents)
		team = append(team, *e)
	}
	sort.Slice(team, func(i, j int) bool {
		if team[i].LastSession != team[j].LastSession {
			return team[i].LastSession > team[j].LastSession
		}
		return team[i].User < team[j].User // deterministic order on timestamp ties
	})
	return team
}

// Violation is one convention violation caught by a blocking review, parsed
// from the verdict recorded in the audit log. Status is what the trail can
// prove: "awaiting_fix" while the block is the session's latest review; once
// the loop cap releases the turn, the release entry's closing verification
// verdict decides — "fixed" (closing verdict clean, or this file no longer
// flagged), "released_unfixed" (the file is still flagged in the closing
// verdict), or "released" when the release carries no verdict (older logs,
// or the verification pass itself failed).
type Violation struct {
	Seq    int    `json:"seq"`
	Time   string `json:"time"`
	User   string `json:"user,omitempty"`
	File   string `json:"file,omitempty"`
	Rule   string `json:"rule,omitempty"`
	Note   string `json:"note,omitempty"`
	Status string `json:"status"` // awaiting_fix | fixed | released_unfixed | released
}

// violationEnumPrefix strips list numbering ("1. ", "2) ") off verdict lines.
var violationEnumPrefix = regexp.MustCompile(`^\d+[.)]\s+`)

// looksLikeFilePath reports whether a verdict line's first field is plausibly
// a file path — the gate that separates violation lines from judge narration.
func looksLikeFilePath(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t") &&
		(strings.ContainsRune(s, '.') || strings.ContainsRune(s, '/'))
}

// ParseViolations extracts violation lines from a judge verdict: lines shaped
// like `<file>: <convention>: <explanation>` (or `<file>: <note>`) whose
// first field looks like a file path. Judges narrate around the list —
// checklist walk-throughs, "**Violations:**" headers — and narration must
// never enter the structured violations view (observed live: a checklist
// preamble rendered as 12 phantom violations in the hub). Parsing strictly
// loses nothing: the verbatim verdict is always in the audit entry.
func ParseViolations(verdict string) []Violation {
	var out []Violation
	for line := range strings.SplitSeq(verdict, "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "- ")
		line = violationEnumPrefix.ReplaceAllString(line, "")
		line = strings.Trim(line, "`*")
		parts := strings.SplitN(line, ": ", 3)
		if len(parts) < 2 {
			continue
		}
		file := strings.Trim(parts[0], "`* ")
		if !looksLikeFilePath(file) {
			continue
		}
		if len(parts) == 3 {
			out = append(out, Violation{File: file, Rule: parts[1], Note: parts[2]})
		} else {
			out = append(out, Violation{File: file, Note: parts[1]})
		}
	}
	return out
}

// CollectViolations walks the audit trail and returns every violation a
// blocking review recorded, newest first, attributed to the engineer whose
// session it happened in.
func CollectViolations(entries []audit.Entry) []Violation {
	var out []Violation
	user := ""
	pendingFrom := -1 // start of the latest block's violations in out
	for _, entry := range entries {
		switch entry.Kind {
		case "session_start":
			user = entry.User
		case "review":
			switch entry.Result {
			case "violations_blocked":
				pendingFrom = len(out)
				for _, v := range ParseViolations(entry.Verdict) {
					v.Seq = entry.Seq
					v.Time = entry.Time
					v.User = user
					v.Status = "awaiting_fix"
					out = append(out, v)
				}
			case "loop_cap_release":
				if pendingFrom >= 0 {
					for i := pendingFrom; i < len(out); i++ {
						out[i].Status = ReleaseStatus(out[i], entry.Verdict)
					}
					pendingFrom = -1
				}
			case "clean":
				// a full clean review after a block re-judged the same
				// files against the rules and found nothing: the blocked
				// violations were fixed (seen with agents whose retry stop
				// carries no loop-cap signal, before bailiff owned the cap)
				if pendingFrom >= 0 {
					for i := pendingFrom; i < len(out); i++ {
						out[i].Status = "fixed"
					}
					pendingFrom = -1
				}
				// a clean review also remediates earlier unfixed violations
				// in the files it covered — e.g. a "fix these violations"
				// turn after a released-unfixed one
				for i := range out {
					switch out[i].Status {
					case "released_unfixed", "released", "awaiting_fix":
						if coversFile(entry.Files, out[i].File) {
							out[i].Status = "fixed"
						}
					}
				}
			}
		}
	}
	slices.Reverse(out)
	return out
}

// coversFile reports whether a review's file list includes file. Review
// entries may record absolute paths while verdict lines name files relative
// to the project, so a suffix match bridges the two.
func coversFile(files []string, file string) bool {
	if file == "" {
		return false
	}
	for _, f := range files {
		if f == file || strings.HasSuffix(f, "/"+file) {
			return true
		}
	}
	return false
}

// ReleaseStatus resolves a pending violation's fate from the release entry's
// closing verification verdict. Matching is by file, not rule text — the
// judge words the same convention differently between calls, but file names
// are stable — so a partially fixed file conservatively stays unfixed. A
// non-clean closing verdict with no parseable violation lines also keeps
// everything unfixed rather than inferring a fix from silence.
func ReleaseStatus(v Violation, closingVerdict string) string {
	if closingVerdict == "" {
		return "released" // no verification recorded (older log, or the pass failed)
	}
	if audit.IsCleanVerdict(closingVerdict) {
		return "fixed"
	}
	remaining := ParseViolations(closingVerdict)
	if len(remaining) == 0 {
		return "released_unfixed"
	}
	files := map[string]bool{}
	for _, r := range remaining {
		files[r.File] = true
	}
	if files[v.File] {
		return "released_unfixed"
	}
	return "fixed"
}

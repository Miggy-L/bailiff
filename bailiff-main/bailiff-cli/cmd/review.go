package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/internal/audit"
	"github.com/spf13/cobra"
)

// maxRetrievalQueryChars bounds how much of the diff is used as the semantic
// search query (the embedding model reads at most 512 tokens anyway), and
// maxJudgeDiffChars bounds how much diff is sent to the judge model.
const maxRetrievalQueryChars = 2000
const maxJudgeDiffChars = 30000

// judgeEnvVar marks a process spawned (directly or via hooks) by bailiff's
// own judge call: judgeEnv sets it on the child and inJudgeSession reads it.
const judgeEnvVar = "BAILIFF_JUDGE"

// inJudgeSession reports whether this process runs inside bailiff's own judge
// call. All hook bodies exit immediately when it is set, so the reviewer can
// never trigger enrichment or another review of itself.
func inJudgeSession() bool {
	return os.Getenv(judgeEnvVar) == "1"
}

// hookPayload guards and reads a hook body's stdin. It returns proceed=false
// inside a judge session (hooks stand down there) or when stdin cannot be
// read — every hook fails open in both cases.
func hookPayload() (raw []byte, proceed bool) {
	if inJudgeSession() {
		return nil, false
	}
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		return nil, false
	}
	return raw, true
}

// recordedChanges returns the deduplicated list of file paths the post-tool
// recorder captured this turn, in first-touched order. Only files inside the
// project directory count: the recorder also sees the agent's out-of-tree
// writes (e.g. its own memory directory under ~/.claude), which are not this
// project's changes — and git rejects pathspecs outside the repository, which
// would fail the whole review.
func recordedChanges() []string {
	raw, err := os.ReadFile(sessionChangesFile)
	if err != nil {
		return nil
	}
	projectDir, err := os.Getwd()
	if err != nil {
		return nil
	}
	// resolve symlinks on both sides so the prefix check compares real paths
	// (macOS puts temp dirs behind /var -> /private/var)
	if resolved, err := filepath.EvalSymlinks(projectDir); err == nil {
		projectDir = resolved
	}
	seen := map[string]bool{}
	var files []string
	for line := range strings.SplitSeq(string(raw), "\n") {
		path := strings.TrimSpace(line)
		if path == "" || seen[path] {
			continue
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			continue
		}
		// EvalSymlinks also drops files a later edit deleted again
		abs, err = filepath.EvalSymlinks(abs)
		if err != nil {
			continue
		}
		if abs != projectDir && !strings.HasPrefix(abs, projectDir+string(os.PathSeparator)) {
			continue
		}
		seen[path] = true
		files = append(files, path)
	}
	return files
}

// blockedStopMarker records that the current turn's stop was already blocked
// once. It makes the review loop cap bailiff-owned instead of trusting each
// agent's retry signal — observed live: gemini's retry stop arrives without
// stop_hook_active, and an agent-signal-only cap would re-block a
// non-cooperating agent forever.
const blockedStopMarker = ".bailiff/blocked-stop"

// clearSessionChanges empties the recorder file and the blocked-stop marker
// once a review lets the turn end, so the next turn starts with a clean
// slate. The tree snapshot is refreshed to the post-turn state for the same
// reason: the next turn's shell-edit detection must diff against how this
// turn left the tree.
func clearSessionChanges() {
	_ = os.Remove(sessionChangesFile)
	_ = os.Remove(blockedStopMarker)
	writeTreeSnapshot()
	// the turn's audit entries are final now — replicate them to the hub, if
	// one is configured, while the trail is at a clean turn boundary
	autoHubSync()
}

// turnFiles is the review's change list: the union of bailiff's two change
// detectors. The post-tool recorder attributes precisely — it fires on the
// agent's own edit tools — but is blind to files changed through shell
// commands (sed, go fmt, generators, redirects), whose hook payloads carry no
// file path to record. The tree snapshot closes that gap: any project file
// whose content diverged from the turn-start baseline is included, however it
// was changed. Deduplicated by resolved absolute path, recorder entries
// first, so first-touched order is preserved where it is known.
func turnFiles() []string {
	seen := map[string]bool{}
	var files []string
	for _, file := range append(recordedChanges(), snapshotChanges()...) {
		key := file
		if abs, err := filepath.Abs(file); err == nil {
			key = abs
			if resolved, err := filepath.EvalSymlinks(abs); err == nil {
				key = resolved
			}
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		files = append(files, file)
	}
	return files
}

// collectDiff builds a review-ready description of what changed in the given
// files: the git diff against HEAD for tracked files, plus the full content of
// untracked (newly created) files, which git diff does not show.
func collectDiff(files []string) (string, error) {
	diffArgs := append([]string{"diff", "HEAD", "--"}, files...)
	diff, err := exec.Command("git", diffArgs...).Output()
	if err != nil {
		return "", fmt.Errorf("git diff failed (is this a git repository?): %w", err)
	}

	var changes strings.Builder
	changes.Write(diff)
	// untracked (new) files are invisible to git diff; list them in one
	// batched call (-z: NUL-separated, unquoted paths) and append their content
	lsArgs := append([]string{"ls-files", "--others", "--exclude-standard", "-z", "--"}, files...)
	untracked, err := exec.Command("git", lsArgs...).Output()
	if err != nil {
		return changes.String(), nil
	}
	for file := range strings.SplitSeq(string(untracked), "\x00") {
		if file == "" {
			continue
		}
		content, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		fmt.Fprintf(&changes, "\n--- new file: %s ---\n%s\n", file, content)
	}
	return changes.String(), nil
}

// judgeDiff asks the active agent's judge model whether the changes violate
// any of the given team conventions (as formatted rule strings — the same
// strings the audit log records, so the log shows exactly what the judge
// saw). It returns the model's verdict text: "CLEAN" or a list of violations.
func judgeDiff(agent Agent, diff string, ruleTexts []string) (string, error) {
	if len(diff) > maxJudgeDiffChars {
		diff = diff[:maxJudgeDiffChars] + "\n[diff truncated by bailiff]"
	}

	var prompt strings.Builder
	prompt.WriteString("You are Bailiff, an automated reviewer that checks code changes against team conventions.\n\n")
	prompt.WriteString("Team conventions:\n")
	for _, rule := range ruleTexts {
		fmt.Fprintf(&prompt, "- %s\n", rule)
	}
	prompt.WriteString("\nCode changes (git diff, plus full content of any new files):\n")
	prompt.WriteString(diff)
	prompt.WriteString("\n\nGo through the conventions one at a time and check the changes against each before concluding. ")
	prompt.WriteString("Judge ONLY against the conventions listed above; do not raise any other issues. ")
	prompt.WriteString("If the changes violate a convention, list each violation on its own line as `<file>: <convention>: <one-line explanation>`. ")
	prompt.WriteString("If there are no violations, reply with exactly: CLEAN")

	return runJudge(agent, prompt.String())
}

// turnReview carries the review pipeline's outcome plus the evidence needed
// to audit it: the files reviewed, the head of the retrieval query the rules
// were selected with, and the rules the judge saw. stage is "" when a
// verdict was produced; "no_changes", "empty_diff", and "no_relevant_rules"
// are the normal early exits, and "diff collection", "memory search",
// "judge call" name the failed stage when err is set.
type turnReview struct {
	verdict   string
	files     []string
	queryHead string
	ruleTexts []string
	// memoryHash is the SHA-256 of memory.json at review time — the rulebook
	// version this verdict was judged under. Recorded per review because
	// memory.json can change mid-session (the agent itself can edit it), so
	// the session_start hash cannot bind a later verdict to its rules.
	memoryHash string
	// rulebookStale marks a retrieval served from memory_embeddings.json
	// older than memory.json: memoryHash names the rulebook in force, but the
	// retrieved rules may predate it. Never set on the full-set path, which
	// reads memory.json directly.
	rulebookStale bool
	stage         string
	err           error
}

// reviewQueryHeadChars bounds how much of the retrieval query is recorded in
// the audit entry — enough to see what the rules were selected against.
const reviewQueryHeadChars = 500

// queryFromDiff reduces a diff to the text worth embedding. The synthetic
// new-file headers and git diff machinery (file headers, hunk markers, index
// lines) steer the embedding toward file-and-repository language and away
// from the code itself — measured live: the same file content with a leading
// "--- new file:" header retrieves a disjoint rule set that misses naming
// conventions the bare content ranks first. Change markers are stripped so
// added/removed lines embed as code. The judge still receives the full diff;
// only the retrieval query is cleaned.
func queryFromDiff(diff string) string {
	var query strings.Builder
	for line := range strings.SplitSeq(diff, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "diff --git"),
			strings.HasPrefix(trimmed, "index "),
			strings.HasPrefix(trimmed, "--- "),
			strings.HasPrefix(trimmed, "+++ "),
			strings.HasPrefix(trimmed, "@@"):
			continue
		}
		line = strings.TrimPrefix(line, "+")
		line = strings.TrimPrefix(line, "-")
		query.WriteString(line)
		query.WriteByte('\n')
	}
	return query.String()
}

// isCleanVerdict reports whether the judge declared the diff clean. The
// prompt asks for exactly "CLEAN", but judges wrap it — haiku in code
// fences, gemini behind tool-use narration — so CLEAN is accepted as the
// first or last meaningful line of the verdict (shared with the hub's
// violation tracking via the audit package).
func isCleanVerdict(verdict string) bool {
	return audit.IsCleanVerdict(verdict)
}

// reviewTopK is the review's retrieval budget. Wider than the enricher's:
// injected context should stay small, but a convention the review fails to
// retrieve is a convention that cannot be enforced, so recall wins here.
const reviewTopK = 10

// reviewAllRulesMax: when the memory set holds at most this many facts, the
// review sends ALL of them to the judge and skips retrieval entirely.
// Retrieval exists to keep the judge prompt small, but it is the review's
// weakest link — observed live, twice: a naming rule missed because the
// diff's domain language dominated the embedding. A judge prompt fits dozens
// of rules easily, and skipping retrieval also skips the embedding-model
// load on the review path.
const reviewAllRulesMax = 40

// allMemoryFacts loads the full memory set as rule entries (no embeddings —
// they are not needed when retrieval is skipped).
func allMemoryFacts() []searchResult {
	raw, err := os.ReadFile("memory.json")
	if err != nil {
		return nil
	}
	var memory map[string][]string
	if json.Unmarshal(raw, &memory) != nil {
		return nil
	}
	var facts []searchResult
	for _, category := range memoryCategories {
		for _, text := range memory[category] {
			facts = append(facts, searchResult{embeddedFact: embeddedFact{Category: category, Text: text}})
		}
	}
	return facts
}

// turnVerdict runs the full review pipeline over the turn's recorded files:
// collect the diff, retrieve the relevant team rules, judge.
func turnVerdict(agent Agent) turnReview {
	r := turnReview{}
	r.files = turnFiles()
	if len(r.files) == 0 {
		r.stage = "no_changes"
		return r
	}
	diff, err := collectDiff(r.files)
	if err != nil {
		r.stage, r.err = "diff collection", err
		return r
	}
	if strings.TrimSpace(diff) == "" {
		r.stage = "empty_diff"
		return r
	}
	// the rulebook version this review runs under, captured before the rules
	// are loaded so the hash and the rules come from the same moment
	r.memoryHash = memorySetHash()
	// a small rulebook goes to the judge whole; retrieval (and its embedding
	// cost and recall risk) is reserved for memory sets too large to inline
	rules := allMemoryFacts()
	if len(rules) > 0 && len(rules) <= reviewAllRulesMax {
		r.queryHead = "(retrieval skipped: full memory set sent to judge)"
	} else {
		r.rulebookStale = embeddingsStale()
		query := queryFromDiff(diff)
		if len(query) > maxRetrievalQueryChars {
			query = query[:maxRetrievalQueryChars]
		}
		r.queryHead = query
		if len(r.queryHead) > reviewQueryHeadChars {
			r.queryHead = r.queryHead[:reviewQueryHeadChars]
		}
		var err error
		rules, err = relevantMemories(query, reviewTopK)
		if err != nil {
			r.stage, r.err = "memory search", err
			return r
		}
	}
	if len(rules) == 0 {
		r.stage = "no_relevant_rules"
		return r
	}
	r.ruleTexts = make([]string, len(rules))
	for i, rule := range rules {
		r.ruleTexts[i] = rule.label()
	}
	r.verdict, err = judgeDiff(agent, diff, r.ruleTexts)
	if err != nil {
		r.stage, r.err = "judge call", err
		r.verdict = ""
	}
	return r
}

// releaseTurn handles the loop-cap stop: the turn ends no matter what
// happens here, but one record-only judge pass over the final diff closes
// the audit story — were the blocked violations fixed, or did they go to the
// engineer? The closing verdict lands in the release entry (CLEAN proves the
// fix; remaining violations name what got through); any pipeline failure
// degrades to a release entry without a verdict. Nothing here can block.
func releaseTurn(agent Agent) {
	entry := auditEntry{Kind: "review", Result: "loop_cap_release"}
	r := turnVerdict(agent)
	entry.Files = r.files
	entry.Query = r.queryHead
	entry.Rules = r.ruleTexts
	entry.MemorySetHash = r.memoryHash
	entry.RulebookStale = r.rulebookStale
	switch {
	case r.err != nil:
		entry.Detail = fmt.Sprintf("turn allowed to end after an earlier block; closing verification unavailable (%s failed: %v)", r.stage, r.err)
	case r.stage != "":
		entry.Detail = fmt.Sprintf("turn allowed to end after an earlier block; closing verification had nothing to judge (%s)", r.stage)
	case isCleanVerdict(r.verdict):
		entry.Verdict = r.verdict
		entry.Detail = "turn allowed to end after an earlier block; closing verification: clean — the blocked violations were fixed"
	default:
		entry.Verdict = r.verdict
		entry.Detail = "turn allowed to end after an earlier block; closing verification found remaining violations, now in the engineer's hands"
	}
	appendAudit(entry)
	clearSessionChanges()
}

// runReview is the stop hook body: the once-per-turn convention review. When
// the agent tries to finish a turn it diffs the files recorded by the
// post-tool hook, retrieves the team memories relevant to that diff, and asks
// the judge model for a verdict. Violations block the stop, so the agent
// receives them as feedback and fixes them before the engineer sees the
// result; a stop that was already blocked once is allowed through (loop cap),
// surfacing any remaining issues to the engineer instead of looping. Every
// failure path fails open — a broken reviewer must never trap the engineer's
// session.
func runReview() error {
	raw, proceed := hookPayload()
	if !proceed {
		return nil
	}

	agent := activeAgent()
	// a payload that fails to parse counts as not-yet-blocked
	alreadyBlocked, _ := agent.ParseStopHook(raw)
	// bailiff's own marker backs up the agent's retry signal: gemini's
	// retry stops carry no stop_hook_active, so without the marker a
	// non-cooperating agent could be re-blocked forever
	if !alreadyBlocked {
		_, err := os.Stat(blockedStopMarker)
		alreadyBlocked = err == nil
	}

	// loop cap: we already blocked this stop once, let the turn end now —
	// after a record-only verification pass that closes the audit story
	if alreadyBlocked {
		releaseTurn(agent)
		return nil
	}

	r := turnVerdict(agent)
	verdict, files, ruleTexts := r.verdict, r.files, r.ruleTexts
	switch {
	case r.err != nil:
		fmt.Fprintf(os.Stderr, "bailiff review: %v\n", r.err)
		appendAudit(auditEntry{Kind: "review", Files: files, Query: r.queryHead, Rules: ruleTexts, MemorySetHash: r.memoryHash, RulebookStale: r.rulebookStale, Result: "error",
			Detail: fmt.Sprintf("%s failed, review skipped (fail-open): %v", r.stage, r.err)})
		return nil
	case r.stage == "no_changes":
		// logged so the trail shows the turn ended with nothing to review,
		// not that the reviewer failed to run
		appendAudit(auditEntry{Kind: "review", Result: "no_changes"})
		return nil
	case r.stage != "":
		// empty_diff or no_relevant_rules: nothing for the judge to do
		appendAudit(auditEntry{Kind: "review", Files: files, Query: r.queryHead, MemorySetHash: r.memoryHash, RulebookStale: r.rulebookStale, Result: r.stage})
		clearSessionChanges()
		return nil
	}

	if isCleanVerdict(verdict) {
		// the clean pass is logged too: a trail that only shows catches
		// proves nothing about the turns where nothing was flagged
		appendAudit(auditEntry{Kind: "review", Files: files, Query: r.queryHead, Rules: ruleTexts, MemorySetHash: r.memoryHash, RulebookStale: r.rulebookStale, Verdict: verdict, Result: "clean"})
		clearSessionChanges()
		return nil
	}

	// violations found: record the catch, then block the stop and hand the
	// violations to the agent as feedback
	appendAudit(auditEntry{Kind: "review", Files: files, Query: r.queryHead, Rules: ruleTexts, MemorySetHash: r.memoryHash, RulebookStale: r.rulebookStale, Verdict: verdict, Result: "violations_blocked",
		Detail: fmt.Sprintf("blocked %s from ending its turn; violations sent back for correction", agent.Name())})

	out, err := agent.BlockStop(
		"Bailiff reviewed your changes against the team's conventions and found violations:\n" +
			verdict + "\nFix these violations. If a violation is genuinely required, explain why to the user.")
	if err != nil {
		return nil
	}
	// remember the block so the next stop releases even if the agent's
	// retry payload doesn't say it is a retry
	_ = os.WriteFile(blockedStopMarker, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o644)
	fmt.Println(string(out))
	return nil
}

// reviewCmd is the plumbing subcommand wired to the agent's end-of-turn hook
// by `bailiff <agent>`. Hidden because engineers never run it by hand.
var reviewCmd = &cobra.Command{
	Use:    "review",
	Short:  "Hook: end-of-turn review of changes against team conventions",
	Hidden: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runReview()
	},
}

func init() {
	rootCmd.AddCommand(reviewCmd)
}

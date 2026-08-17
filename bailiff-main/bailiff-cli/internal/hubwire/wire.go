// Package hubwire is the wire protocol between the CLI's hub sync client and
// the hub server: the push request/response shapes and the API paths. It
// exists so client and server marshal the same bytes by construction, and
// carries no logic.
package hubwire

// Push modes. Full pushes audit lines verbatim, so the server can re-verify
// the hash chain byte for byte. Metadata redacts the code-bearing fields
// (query, verdict, rules, detail) before pushing; the server then anchors the
// client-claimed head hash without being able to verify it, and the hosted
// violations view shows counts, not contents.
const (
	ModeFull     = "full"
	ModeMetadata = "metadata"
)

// PushPath is the ingest endpoint, versioned so the protocol can evolve
// without breaking older CLIs silently.
const PushPath = "/api/v1/push"

// PushRequest carries one incremental batch of audit-log lines.
type PushRequest struct {
	// Project names the audit trail these lines belong to. The server keys
	// storage by it, so two repos claiming the same name collide loudly.
	Project string `json:"project"`
	// Mode is ModeFull or ModeMetadata; the server records it and skips
	// chain verification for metadata pushes.
	Mode string `json:"mode"`
	// FromSeq is the sequence number of the first line in Lines. The server
	// only accepts a batch that starts exactly one past its stored last seq;
	// anything else answers 409 with the server's last seq so the client can
	// re-slice and retry.
	FromSeq int `json:"from_seq"`
	// Lines are raw audit-log lines (redacted re-serializations in metadata
	// mode), in seq order, without trailing newlines.
	Lines []string `json:"lines"`
	// HeadHash is the SHA-256 of the client's last raw local line — the
	// chain head being anchored. In full mode the server recomputes it and
	// refuses a mismatch; in metadata mode it is recorded as claimed.
	HeadHash string `json:"head_hash"`
}

// PushResponse reports the server's stored last seq — after a successful
// append, or as the resync point on a 409 conflict.
type PushResponse struct {
	LastSeq int    `json:"last_seq"`
	Error   string `json:"error,omitempty"`
}

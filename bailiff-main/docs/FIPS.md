# FIPS 140-3: validated cryptography for the audit trail

Bailiff's audit log is a hash chain, and its integrity claims are only as
credible as the module computing the hashes. Under NIST 800-53, cryptography
used as a security function (SC-13, AU-9/AU-10) must come from a
FIPS-validated module — otherwise an assessor treats the chain as
decorative. Bailiff builds against the **FIPS 140-3 Go Cryptographic
Module**, natively validated:

| | |
|---|---|
| Module | Go Cryptographic Module **v1.0.0** (frozen from Go 1.24) |
| CMVP validation | **Certificate #5247** |
| CAVP algorithms | Certificate A6650 |
| Selected by | `GOFIPS140=v1.0.0` at build time (Makefile and Dockerfile defaults) |
| Runtime default | FIPS mode **on** (`DefaultGODEBUG=fips140=on` stamped into the binary) |

The pin is deliberate: `v1.0.0` is the version the certificate names.
Floating values (`latest`, `certified`) would silently move the binary onto
a different module than the number an assessor cites. When a newer module
version obtains its certificate, bump `GOFIPS140` in the Makefile and
Dockerfile and add the version → certificate mapping in `cmd/fips.go`.

## What runs inside the validated module

- **The audit hash chain** — every `prev_hash` link, chain verification
  (`bailiff audit verify`), and the reproducible fingerprints
  (`memory_set_hash`, `config_hash`) all go through one SHA-256 helper
  (`sha256Hex` in `cmd/auditlog.go`), which in FIPS mode executes inside the
  module. Outputs are byte-identical to a non-FIPS build — SHA-256 is
  SHA-256 — so logs written before this change still verify, and auditors
  still reproduce hashes with plain `sha256sum`.
- **TLS for bailiff's own connections** — the native judge backends
  (`bedrock`, `openai`) use stdlib TLS, which in FIPS mode refuses to
  negotiate any protocol version, cipher suite, or key exchange that is not
  FIPS-approved.
- **AWS request signing** — SigV4's HMAC-SHA256 in the AWS SDK uses stdlib
  crypto, and bailiff injects its own HTTP client into the SDK, so Bedrock
  and STS traffic rides the same stack.

## Verifying it — binary, session, and log

**The binary:** `go version -m $(which bailiff-cli)` shows the build
settings stamped into the executable:

    build  GOFIPS140=v1.0.0-...
    build  DefaultGODEBUG=fips140=on

**Each session:** every `session_start` audit entry records the *actual
runtime* module state:

    "fips140": "on (Go Cryptographic Module v1.0.0, CMVP #5247)"

This is attestation, not assumption — a session run with
`GODEBUG=fips140=off` (the one runtime override) is honestly recorded as
`"fips140": "off"` in the tamper-evident trail, and the hub's policy strip
shows the same state.

**The log:** `bailiff audit verify` re-runs the whole chain inside whatever
module the verifying binary carries and says so:

    audit log intact: N entries, chain verified (SHA-256, FIPS 140-3 mode: on (Go Cryptographic Module v1.0.0, CMVP #5247))

## Honest limits

- **Integrity, not authentication.** The hash chain proves the log wasn't
  altered after the fact; it does not prove *who* wrote it. Cryptographic
  signatures over entries are the roadmap item for full AU-10
  non-repudiation — the validated module already covers ECDSA (and ML-DSA
  from module v1.26.0) for exactly that.
- **Child processes are outside the boundary.** The vendor CLIs bailiff
  supervises (`claude`, `gemini`, `codex`, `agy`) do their own TLS in their
  own runtimes. See the layered-guarantee section of
  [EGRESS.md](EGRESS.md) — same boundary, same honesty.
- **Non-validated crypto code exists in the binary but is unreachable from
  bailiff.** The ML stack's filesystem abstraction (hugot → viant/afs)
  links `golang.org/x/crypto/ssh` for an SCP transport no bailiff code path
  invokes — the embedding model path is always a local directory, never a
  URL. In FIPS mode the runtime additionally refuses non-approved TLS
  algorithms; the linked-but-unreachable SSH code performs no security
  function for bailiff.
- **The Go team's own disclaimer applies:** using a validated module does
  not by itself satisfy every regulatory requirement; the deployment
  context (boundary, key management, policy) is the agency's.

## Operational notes

- **FIPS TLS is strict by design.** A gateway or endpoint that only offers
  non-approved cipher suites will fail the handshake. AWS endpoints
  (including GovCloud, and the `*-fips.` endpoint variants) negotiate
  approved suites. Plain-HTTP loopback (an on-box Ollama in offline mode)
  involves no TLS and is unaffected.
- **Do not use `GODEBUG=fips140=only`.** It is a best-effort testing aid
  that panics on non-approved algorithm use and is explicitly not for
  production.
- **Air-gapped builds:** the toolchain fetches the frozen module snapshot
  through the module proxy on first use. For offline build environments,
  populate the module cache from a connected machine
  (`GOFIPS140=v1.0.0 go mod download` / copy `$GOMODCACHE`) first.
- **Performance:** FIPS mode's measurable costs are in key generation and
  DRBG seeding. Bailiff generates no keys; hashing throughput is
  unaffected.

## NIST 800-53 mapping

- **SC-13 (Cryptographic Protection):** all first-party cryptography —
  hashing and TLS — executes in a CMVP-validated module (#5247), selected
  at build time and attested at runtime.
- **AU-9 (Protection of Audit Information):** audit-log integrity is a
  hash chain whose links are computed and verified inside the validated
  module; any modification, deletion, or reordering of past entries breaks
  verification.
- **AU-10 (Non-repudiation):** partially supported today — the chain binds
  entries to their history, and each `session_start` records the engineer's
  git identity; entry signatures (validated-module ECDSA) are the planned
  completion.

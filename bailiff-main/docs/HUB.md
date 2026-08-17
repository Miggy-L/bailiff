# The hosted hub: fleet-wide audit trails, verified and anchored

`bailiff hub` serves one project on one engineer's machine. The hosted hub —
the `bailiff-hub` binary — is its fleet counterpart: CLIs push their audit
trails to it, it **re-verifies every pushed chain on ingest**, **anchors
every chain head with its own timestamp**, and serves a fleet overview plus
the same per-project page the local hub renders.

It is designed to be hosted *inside the customer's authorized boundary* —
the same VPC or enclave the model endpoints live in — not by a third party.
Nothing about bailiff's zero-telemetry posture changes: replication is
opt-in per project, goes only to the host the config names, and that host is
subject to the same egress allow list as every other endpoint bailiff dials.

## What the hub adds to the audit story

The local hash chain proves ordering: editing or reordering past entries
breaks it. It cannot prove history against an adversary who rewrites the
whole file and recomputes every hash. The hub closes that gap by being an
**external witness**:

- On every push, the server re-runs chain verification over the pushed
  lines (`prev_hash`, `seq`, and the client's claimed head hash must all
  bind). A tampered batch never lands on disk.
- Every accepted push appends an anchor record — the chain head hash plus
  the *server's* clock — to `anchors.jsonl`. A local log later rewritten
  will no longer match its anchored heads.
- The fleet view re-walks every stored trail on read, so "chain verified"
  on the page means verified from the stored bytes at that moment, not
  remembered from ingest.

Stated honestly: the anchor is as trustworthy as the hub host. An attacker
who controls both an engineer's machine and the hub's disk can rewrite
both. The hub raises the bar from "edit one local file" to "compromise a
separately-administered server," which is what an external witness is for.
Deployments that need more can ship `anchors.jsonl` to WORM storage (S3
object lock, a log pipeline) — it is small, append-only JSONL.

## Server

    BAILIFF_HUB_TOKEN=<push token> bailiff-hub --addr 127.0.0.1:8421 --data ./bailiff-hub-data

- **Pure Go, no CGO, one binary, file-backed storage.** Each project gets a
  directory holding `audit-log.jsonl` (the pushed lines, verbatim),
  `meta.json`, and `anchors.jsonl`. The stored trail is byte-identical to
  what the CLI writes, so `bailiff audit verify` works directly against a
  copy lifted off the hub — the hub adds a witness, not a translation.
- **Push auth**: pushes require `Authorization: Bearer $BAILIFF_HUB_TOKEN`.
  Refuses to start without a token unless `--no-auth` says the network is
  trusted.
- **Viewer auth is the deployment's job**: read endpoints and the UI are
  unauthenticated at the binary level. The server binds loopback by
  default; serving a team means fronting it with the boundary's own proxy
  and SSO (an internal ALB with OIDC, the enclave's reverse proxy). This is
  deliberate — a half-built login system would displace the SSO integration
  regulated deployments require anyway.
- Builds with `make hub`, containerized in `Dockerfile.hub`:

      docker build -f Dockerfile.hub -t bailiff-hub .
      docker run -d -p 8421:8421 -v hubdata:/data -e BAILIFF_HUB_TOKEN=... bailiff-hub

## Client

Add a `hub` section to `.bailiff/config.json`:

```json
{
  "hub": {
    "url": "https://bailiff-hub.corp.internal",
    "auth_env": "BAILIFF_HUB_TOKEN",
    "mode": "full",
    "project": "asset-tracker"
  }
}
```

- `url` — the hub. Validated at config load like every endpoint: in an
  enforcing egress mode it must be on the allow list, and the push itself
  goes through the same dialer that physically cannot reach anything else.
- `auth_env` — the *name* of the env var holding the push token (names
  only; credential values never enter config-derived audit surfaces).
- `project` — the trail's identity on the hub; defaults to the project
  directory's name. Two repos must not share a name.
- `mode` — `full` (default) pushes audit lines verbatim so the hub can
  verify the chain byte-for-byte. `metadata` redacts the code-bearing
  fields (retrieval query, verdicts, rule texts, details) before pushing:
  team activity, review outcomes, and egress posture still aggregate, but
  the hub can only *record* the claimed chain head, not verify it, and the
  hosted violations view loses per-violation detail. The honest trade for
  keeping source fragments inside the repo boundary. Hashes survive
  redaction: each review's `memory_set_hash` (the rulebook version the
  verdict was judged under) still reaches the hub, so rulebook drift across
  a fleet stays visible even in metadata mode.

Sync is incremental (a cursor in `.bailiff/hub-sync-state.json`) and runs
automatically at session start and at every turn's end, best-effort — an
unreachable hub never disturbs a session; the trail catches up on the next
push. `bailiff hub sync` pushes by hand and surfaces errors interactively.
A hub that answers with a cursor conflict is re-tried once from the
server's position; a hub that claims *more* entries than the local log
holds is a hard error (a rewritten local log, or two repos pushing under
one name) that needs a human.

## Evidence export

Both hubs export a project's trail as a single **evidence bundle** — the
JSON document a compliance officer files with an assessment package. The
local hub serves it at `/api/evidence`, the hosted hub at
`/api/v1/project/<slug>/evidence`; both pages have an "Evidence bundle"
download button.

The bundle is self-contained and independently verifiable: it embeds the
audit lines **verbatim** (write them back to a file, one per line, and
`bailiff audit verify` checks them without any access to the hub), the
chain verification result computed at export time, and the derived views an
assessor would otherwise assemble by hand — activity per engineer, every
violation and its fate, the rulebook versions in force with per-version
review counts, and the endpoint posture the trail's latest `session_start`
attests. Hosted exports additionally carry the server's anchor records, so
the bundle brings its external witness along. Everything derived is
recomputable from the embedded lines; the lines are the evidence.

A metadata-mode trail exports as honestly unverified (redacted lines were
re-serialized at push time, so their hashes cannot bind), with the reason
stated in the bundle itself. A broken chain still exports — the break is
the finding, and it is on record in the bundle's `chain` section.

## What does not leave the machine

Memory contents (`memory.json`) are not replicated — the per-project page
says so rather than showing an empty rulebook. Endpoint-policy details on
the hosted page come from what the trail itself attests (each
`session_start` entry's `egress_mode`, `judge_backend`, `fips140`,
`config_hash`), not from any side channel. In `metadata` mode, no source
fragments leave the repo boundary at all.

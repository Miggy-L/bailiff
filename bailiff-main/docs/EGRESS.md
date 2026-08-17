# Egress: every byte that can leave the machine, and how it's controlled

Bailiff is built to run inside authorized boundaries — federal networks,
FedRAMP environments, air-gapped enclaves. This document enumerates every
outbound connection the tool can cause, states the guarantees bailiff itself
enforces, and is explicit about where those guarantees end and the network
boundary takes over.

## Zero telemetry

**The bailiff binary contains no telemetry, analytics, crash reporting,
update checks, or phone-home code paths of any kind. None. Ever.**

This is verifiable, not aspirational:

- `bailiff-cli/go.mod` has no networking dependencies — no LLM SDKs beyond
  the AWS SDK used for the optional Bedrock judge backend, no analytics
  libraries, no HTTP frameworks.
- The only inbound listener is `bailiff hub`, bound to `127.0.0.1` by
  default.
- Version info comes from the build metadata Go stamps into the binary
  (`debug.ReadBuildInfo`), never from a version-check request. User identity
  in the audit log comes from local `git config`.
- The embedding model never downloads at runtime: bailiff errors if
  `~/.bailiff/models/bge-large-en-v1.5/model.onnx` is absent rather than
  fetching it (the Docker image fetches it at *build* time).

## Egress inventory

Everything below is the complete list. If it isn't in this table, the binary
cannot cause it.

| # | Traffic | Produced by | Destination | Controlled by |
|---|---------|-------------|-------------|---------------|
| 1 | Interactive agent session | The vendor CLI bailiff spawns (`claude`, `gemini`, `codex`, `agy`) | Whatever that CLI is configured to reach | `agents.<name>.env` in `.bailiff/config.json`, validated against the allow list in an enforcing mode (L1) |
| 2 | Judge call, `agent` backend (default) | The same vendor CLI, headless | Same as above | Same env injection + validation; the judge child never runs if the policy can't be resolved |
| 3 | Judge call, `bedrock` backend | Bailiff's own HTTP client | `bedrock-runtime.<region>.amazonaws.com` (+ STS/IMDS for credentials) | Allow-list-enforcing dialer (L2) — a hard in-process guarantee |
| 4 | Judge call, `openai` backend | Bailiff's own HTTP client | The configured `base_url` (a local model server or gateway) | Allow-list-enforcing dialer (L2) |
| 5 | Embeddings | — | **Nothing.** Local ONNX inference only | Model files must be pre-staged on disk; no runtime download path exists |
| 6 | Hub | — | **Nothing outbound.** Inbound HTTP on `127.0.0.1:8420` (unless `--addr` widens it) | The web UI is fully self-contained: no CDN scripts, fonts, or external fetches |
| 7 | Hub sync (opt-in: only with a `hub` section in the config) | Bailiff's own HTTP client | The configured `hub.url` — a self-hosted `bailiff-hub` inside the boundary | Launch-time validation (L1) + allow-list-enforcing dialer (L2), like every endpoint bailiff dials; see [HUB.md](HUB.md) |

## The layered guarantee, stated honestly

**L1 — launch time (fail closed).** With `egress.mode` set to `enforce` or
`offline`, bailiff refuses to *start* a session or make a judge call unless
every configured endpoint checks out: each agent env value that parses as an
http(s) URL must have an allow-listed host, and the judge backend's endpoint
must too. A malformed config, an unknown mode, an enforcing mode with an
empty allow list, or a judge section that contradicts the policy all refuse
the launch — a garbled policy never degrades into no policy.

**L2 — dial time (hard guarantee for bailiff's own traffic).** Every HTTP
request bailiff itself makes (the native judge backends) goes through a
client whose dialer checks the target hostname against the allow list before
any DNS resolution and refuses the connection outright. This covers
redirects and even the AWS SDK's internal credential calls, because the
client is injected into the SDK. Proxy environment variables are ignored by
this client on purpose — a proxy would be dialed in place of the target and
blind the check. Refused dials are recorded in the audit log as
`egress_denied` entries.

**The residual — child processes.** The vendor CLIs are third-party code.
Bailiff sets their environment (base URLs, Bedrock routing, CA bundles) and
validates those endpoints, but it cannot confine another process's sockets:
a CLI could ignore its env, and the agent inside it can run `curl`, fetch
URLs, or talk to MCP servers. **That final layer of enforcement belongs to
the agency network boundary** — VPC egress rules, DNS controls, a
TLS-inspecting proxy (which the `NODE_EXTRA_CA_CERTS`-style config entries
are designed to compose with). DNS rebinding is likewise the boundary's
job. Bailiff's role is to make the compliant path the configured, default,
audited path — and to refuse to start when it isn't.

## Config reference

```json
{
  "egress": {
    "mode": "enforce",
    "allow": [
      "bedrock-runtime.us-gov-west-1.amazonaws.com",
      "sts.us-gov-west-1.amazonaws.com",
      "*.example.mil"
    ]
  },
  "judge": {
    "backend": "bedrock",
    "model": "us-gov.anthropic.claude-haiku-4-5-v1:0",
    "region": "us-gov-west-1"
  },
  "agents": {
    "claude": {
      "required": true,
      "env": { "CLAUDE_CODE_USE_BEDROCK": "1", "AWS_REGION": "us-gov-west-1" }
    }
  }
}
```

- `egress.mode` — `off` (or absent: no enforcement, env injection only),
  `enforce` (allow list in force), `offline` (allow list forced to loopback;
  nothing bailiff configures or dials may leave the machine).
- `egress.allow` — hostnames. Exact (`gw.internal`), exact with port
  (`gw.internal:8443` — a port-less entry matches any port), or wildcard
  (`*.example.mil` — subdomains only, not the bare suffix). Case-insensitive.
  Loopback is always allowed.
- `judge.backend` — `agent` (default: the vendor CLI, headless), `bedrock`
  (AWS Bedrock Converse API, GovCloud partitions included), `openai` (any
  OpenAI-compatible chat-completions endpoint: Ollama, llama.cpp, vLLM,
  LiteLLM-style gateways).
- `judge.auth_env` (`openai` backend) — the *name* of an env var holding a
  bearer token. Names only; credential values never appear in config-derived
  audit surfaces.
- `hub` — optional audit-trail replication to a self-hosted hub server; the
  hub URL is validated against the allow list and dialed through the same
  enforcing client as everything else. Absent section = no replication, no
  traffic. See [HUB.md](HUB.md).

## Fail-closed matrix

| Condition | Behavior |
|---|---|
| Config file exists but is unreadable/malformed | Session and judge refuse |
| Egress section invalid (unknown mode, `enforce` with empty allow, `offline` naming a remote host) | Refuse at config load |
| Judge section invalid (unknown backend, missing model/region/base_url, backend contradicts `offline`) | Refuse at config load |
| Agent marked `required` with no env | Session and judge refuse |
| Enforcing mode + agent env URL off the allow list | Session and judge refuse |
| Enforcing mode + judge endpoint off the allow list | Refuse at config load |
| Hub section invalid (fields without a url, unknown mode) or hub host off the allow list | Refuse at config load |
| `BAILIFF_REQUIRE_CONFIG=1` + config file missing | Refuse (for fleet-managed installs — set it in the system profile so a deleted config can't mean "no policy") |
| Config file missing + audit log's last session was enforcing | Refuse (tamper tripwire — heuristic, not cryptographic: whoever can delete the config can delete the log, but the silent downgrade becomes a loud one) |
| Bailiff's own client asked to dial an off-list host | Connection refused in-process, `egress_denied` audit entry |

Reviews themselves fail *open* (a broken judge never traps a session), but
the endpoint policy around them fails *closed*: when the policy can't be
resolved, the judge call is skipped entirely instead of reaching an
unapproved endpoint.

## Deployment recipes

### AWS GovCloud (Bedrock)

Judge verdicts via bailiff's native Bedrock client; the interactive Claude
Code session routed to Bedrock by its own env:

```json
{
  "egress": {
    "mode": "enforce",
    "allow": [
      "bedrock-runtime.us-gov-west-1.amazonaws.com",
      "bedrock.us-gov-west-1.amazonaws.com",
      "sts.us-gov-west-1.amazonaws.com"
    ]
  },
  "judge": {
    "backend": "bedrock",
    "model": "us-gov.anthropic.claude-haiku-4-5-v1:0",
    "region": "us-gov-west-1"
  },
  "agents": {
    "claude": {
      "required": true,
      "env": { "CLAUDE_CODE_USE_BEDROCK": "1", "AWS_REGION": "us-gov-west-1" }
    }
  }
}
```

Notes: model IDs vary by account and partition — list yours with
`aws bedrock list-inference-profiles`. Credentials come from the standard
AWS chain. With EC2 instance roles, also allow `169.254.169.254` (the
metadata endpoint) — the SDK's credential calls go through the enforcing
dialer too. If the agency mandates AWS FIPS endpoints, allow the `-fips`
variants instead (`bedrock-runtime-fips.us-gov-west-1.amazonaws.com`,
`sts-fips.us-gov-west-1.amazonaws.com`); bailiff's own TLS already runs in
FIPS 140-3 mode either way — see [FIPS.md](FIPS.md).

### Azure Government / FedRAMP gateway

Point the judge at the gateway's OpenAI-compatible endpoint and route the
session agent through the same boundary:

```json
{
  "egress": { "mode": "enforce", "allow": ["llm-gw.agency.example"] },
  "judge": {
    "backend": "openai",
    "model": "gpt-4o-mini",
    "base_url": "https://llm-gw.agency.example/v1",
    "auth_env": "AGENCY_GW_TOKEN"
  },
  "agents": {
    "claude": {
      "required": true,
      "env": {
        "ANTHROPIC_BASE_URL": "https://llm-gw.agency.example/anthropic",
        "NODE_EXTRA_CA_CERTS": "/etc/pki/agency-roots.pem"
      }
    }
  }
}
```

### Air-gapped / on-prem (fully offline)

Embeddings are already local; give the judge a local model and nothing
leaves the machine:

```json
{
  "egress": { "mode": "offline" },
  "judge": {
    "backend": "openai",
    "model": "qwen3:8b",
    "base_url": "http://127.0.0.1:11434/v1"
  }
}
```

Works with any OpenAI-compatible local server (`ollama serve` shown; vLLM
and llama.cpp's server work the same way). Pre-stage the embedding model
files in `~/.bailiff/models/bge-large-en-v1.5/` as described in the README —
they are never downloaded at runtime. In offline mode the interactive
session's configured env may only name loopback URLs, and the `agent` and
`bedrock` judge backends are refused outright.

## Audit surface

Each `session_start` entry records the policy in force: `config_hash` (the
SHA-256 of `.bailiff/config.json`, reproducible with `sha256sum` against the
distributed file), `endpoint_env` (env var names only — never values),
`egress_mode`, `judge_backend`, and `judge_model` (which model, at which
place, produces verdicts). Refused dials appear as `egress_denied` entries.
The hub surfaces all of it: mode, allow list, judge backend, denial count,
and config hash.

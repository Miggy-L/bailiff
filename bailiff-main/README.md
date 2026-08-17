# Bailiff

Bailiff is a developer tool designed to prevent code drift, and at the same time, creates audit logs for higher transparency.

The CLI is the point of interaction for engineers. It's a wrapper on top of their agent — Claude Code, Gemini CLI, or Antigravity CLI; the agent layer is pluggable so others can be added.

## How it works

Running `bailiff claude` (or `bailiff gemini` / `bailiff antigravity`) launches a normal interactive agent session with Bailiff wired in as a supervisor via hooks:

1. **Prompt enrichment** — on every prompt, Bailiff semantically searches the team's `memory.json` (embedded locally with bge-large-en-v1.5 via ONNX Runtime) and injects the relevant conventions into the context.
2. **Edit recording** — every file edit is recorded (and audit-logged) so the end-of-turn review knows what to diff. Edit hooks can't see files changed through shell commands (`sed`, formatters, generators), so Bailiff also snapshots the working tree's dirty state at each turn start and folds anything that diverged from that baseline into the review — however the change was made. A pre-edit gate hook also runs (currently a no-op; future home of deterministic rules like protected paths).
3. **End-of-turn review** — when the agent tries to finish a turn, Bailiff diffs the touched files, retrieves the conventions relevant to that diff, and asks a headless judge call on the agent's cheap model tier (e.g. haiku for Claude Code) for a verdict. Violations block the turn and are fed back to the agent to fix; after one blocked stop the turn is allowed to end so it can never loop forever — with a record-only closing verification that re-judges the final diff and writes the outcome (fixed, or released unfixed) into the release entry. Every failure path fails open — a broken reviewer never traps the session.
4. **Audit log** — sessions (including who ran them), edits, and every review verdict (including clean passes) are appended to `.bailiff/audit-log.jsonl`, a hash-chained JSONL file where each entry carries the SHA-256 of the previous line. Any tampering with past entries breaks the chain. Every review entry also records the rulebook version it was judged under — the SHA-256 of `memory.json` at review time (reproducible with `sha256sum`), alongside the exact rule texts the judge saw — so a verdict can always be traced to the rules in force, even when the rulebook changes mid-session; a review whose retrieval ran on embeddings older than the rulebook is flagged as such (`rulebook_stale`).
5. **One rulebook** — supervised sessions disable the agent's own persistent memory where the agent supports it (Claude Code auto-memory off; Gemini memory writes denied by policy), so `memory.json` is the only persistent instruction store in play; each session's `session_start` audit entry records exactly what was disabled (`agent_memory` field), including an honest "not disabled" where an agent offers no switch (Antigravity).
6. **Hub** — `bailiff hub` serves a local webapp over the project: per-engineer session activity, the memory set in force (with embedding sync status), and the full audit trail with live chain verification. With a `hub` section in the config, the trail also replicates to a self-hosted `bailiff-hub` server (automatically at session start and turn end), which re-verifies every pushed chain, anchors its head with a server-side timestamp — making the trail tamper-evident against whole-log rewrites, not just edits — and serves a fleet view across projects. Both hubs export a one-file **evidence bundle** — the audit lines verbatim plus chain verification, per-engineer activity, violations and their fates, and the rulebook versions in force — self-contained and re-verifiable with `bailiff audit verify`, ready to attach to an assessment package. See [docs/HUB.md](docs/HUB.md).

## Commands

    bailiff claude          # launch a supervised Claude Code session
                            # (extra args pass through, e.g. bailiff claude -- -p "hello")
    bailiff gemini          # launch a supervised Gemini CLI session
                            # (enterprise/paid API-key auth only since June 2026)
    bailiff antigravity     # launch a supervised Antigravity CLI (agy) session
    bailiff codex           # launch a supervised OpenAI Codex CLI session
    bailiff embed           # embed memory.json into memory_embeddings.json
                            # (runs automatically on session start when memory.json changes)
    bailiff search <query>  # semantic search over embedded memory (-k to set result count)
    bailiff audit verify    # verify the audit log's hash chain end to end
    bailiff audit violations # running list of every violation caught, newest first
    bailiff hub             # serve the local web hub: team activity, memories,
                            # and the audit trail (default http://127.0.0.1:8420)
    bailiff hub sync        # push the audit trail to the configured hosted hub
                            # (also runs automatically at session start / turn end)

(`enrich`, `pretool`, `posttool`, and `review` also exist as hidden subcommands — they are the hook bodies the supervised agent invokes; engineers never run them by hand.)

## Egress control and endpoint policy

For regulated environments, `.bailiff/config.json` can pin every model call inside an authorized boundary. Setting `egress.mode` to `enforce` makes bailiff refuse to launch a session or judge call whose configured endpoints fall outside the allow list, and `offline` restricts everything to loopback for air-gapped use. The judge can run natively against AWS Bedrock (GovCloud included) or any OpenAI-compatible endpoint (Ollama, vLLM, a FedRAMP gateway) instead of the vendor CLI — those calls go through a dialer that physically cannot reach a non-allowlisted host. Bailiff has **zero telemetry** — no analytics, update checks, or phone-home of any kind.

See [docs/EGRESS.md](docs/EGRESS.md) for the complete egress inventory, the enforcement layers and their honest limits, and deployment recipes (GovCloud Bedrock, Azure Government gateway, fully offline). The audit hash chain and bailiff's own TLS run in the FIPS 140-3 validated Go Cryptographic Module (CMVP #5247), with the module state attested in every session's audit entry — see [docs/FIPS.md](docs/FIPS.md).

## Memory format

`memory.json` lives in the project directory and holds the team's conventions as lists of facts under four categories:

    {
      "personal": ["..."],
      "team": ["..."],
      "codebase": ["..."],
      "architectural": ["..."]
    }

## One-time machine setup

The embedding stack runs fully locally:

1. `brew install onnxruntime` (Bailiff looks for the shared library at Homebrew's Apple Silicon path by default; on other platforms set `BAILIFF_ONNX_LIB` to the ONNX Runtime lib directory)
2. Download `libtokenizers.a` (darwin-arm64) from github.com/daulet/tokenizers releases (v1.27.0) into `~/.bailiff/lib/`
3. Download the bge-large-en-v1.5 ONNX model + tokenizer files from Hugging Face into `~/.bailiff/models/bge-large-en-v1.5/` (`model.onnx`, `tokenizer.json`, `tokenizer_config.json`, `special_tokens_map.json`, `config.json`)

The `claude` CLI must also be installed and authenticated — Bailiff launches it for both the supervised session and the headless judge calls. The same applies per agent: `gemini` for `bailiff gemini`, `agy` (install via `curl -fsSL https://antigravity.google/cli/install.sh | bash`) for `bailiff antigravity`, and `codex` (`npm install -g @openai/codex`, v0.14x+) for `bailiff codex`.

One Antigravity-specific behavior: agy has no way to inject settings for a single session, so `bailiff antigravity` writes `.agents/hooks.json` into the workspace for the session's duration (backing up any existing file) and restores it on exit.

## Docker (recommended install)

The container image packages everything above — the CLI (built with the ORT tag), ONNX Runtime, the tokenizers library, the embedding model, and the `claude`/`gemini`/`codex` CLIs — into one self-contained image, so none of the machine setup is needed. Multi-arch (amd64/arm64) images publish to GHCR on every push to `main` (`:latest`) and every `v*` tag (`.github/workflows/docker.yml`):

    docker run -it --rm -v "$PWD":/workspace -v ~/.claude:/root/.claude \
      ghcr.io/jonathan-beltran/bailiff claude

For a binary-like feel, install the wrapper script instead — it mounts the current project at `/workspace`, mounts whichever agent credential dirs exist on the host (`~/.claude`, `~/.gemini`, `~/.codex`), passes API-key env vars through, and publishes the web hub's port when you run `bailiff hub`:

    curl -fsSL https://raw.githubusercontent.com/Jonathan-Beltran/bailiff/main/scripts/bailiff-docker \
      -o /usr/local/bin/bailiff && chmod +x /usr/local/bin/bailiff
    bailiff claude

Agent credentials come from the mounted `~/.claude` (or pass `-e ANTHROPIC_API_KEY`; for Gemini, `-e GEMINI_API_KEY`). The container sees only what is mounted — the audit log and `memory_embeddings.json` land in the mounted project directory, so they persist on the host. To build the image locally instead: `docker build -t bailiff .`

The hub server ships as its own image (see [docs/HUB.md](docs/HUB.md)):

    docker run -d -p 8421:8421 -v hubdata:/data -e BAILIFF_HUB_TOKEN=... \
      ghcr.io/jonathan-beltran/bailiff-hub

## Developing

Build from `bailiff-cli/` using the Makefile (the ORT build tag and linker flag it sets are required — without them the local embedding model is compiled out and memory features silently disable; it also sets `GOFIPS140=v1.0.0` so all builds use the FIPS 140-3 validated crypto module — see docs/FIPS.md):

    cd bailiff-cli
    make            # builds ./bailiff
    make test       # go test with the same tags/flags
    make install    # go install into GOPATH/bin
    make clean

Run the CLI: `./bailiff`

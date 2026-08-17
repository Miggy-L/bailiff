package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
)

// configFile is bailiff's project configuration, checked into the repository
// alongside memory.json so policy is versioned with the code. Its first job is
// endpoint routing: per-agent environment variables injected into every
// process bailiff spawns for that agent — the interactive session and the
// judge call alike — so both model call paths can be pointed at an internal
// gateway (e.g. ANTHROPIC_BASE_URL, CLAUDE_CODE_USE_BEDROCK + AWS_REGION for
// GovCloud, NODE_EXTRA_CA_CERTS for TLS-inspecting proxies) instead of the
// public cloud default.
//
//	{
//	  "agents": {
//	    "claude": {
//	      "required": true,
//	      "env": {
//	        "ANTHROPIC_BASE_URL": "https://llm-gw.example.mil/anthropic",
//	        "NODE_EXTRA_CA_CERTS": "/etc/pki/dod-roots.pem"
//	      }
//	    }
//	  }
//	}
const configFile = ".bailiff/config.json"

// agentConfig is the per-agent section of the config file. Required marks the
// endpoint env as mandatory: with it set, bailiff refuses to start a session
// (or make a judge call) for this agent unless env is non-empty, so a config
// file that loses its routing entries fails closed instead of silently
// falling through to the public endpoint. A deleted config file is covered
// separately: BAILIFF_REQUIRE_CONFIG for fleet-managed installs, and the
// audit-log tripwire in checkConfigNotDeleted — see docs/EGRESS.md for the
// full layered model.
type agentConfig struct {
	Env      map[string]string `json:"env"`
	Required bool              `json:"required"`
}

// bailiffConfig is the parsed config file plus the hash of the bytes it came
// from, kept so the audit log can record a value an auditor can reproduce
// with sha256sum against the distributed file.
type bailiffConfig struct {
	Agents map[string]agentConfig `json:"agents"`
	Egress egressConfig           `json:"egress"`
	Judge  judgeConfig            `json:"judge"`
	Hub    hubConfig              `json:"hub"`

	fileHash string
}

// loadConfig reads, parses, and validates the project config. A missing file
// is not an error — it means no endpoint policy, the public-cloud default —
// unless BAILIFF_REQUIRE_CONFIG=1 says the install must never run without
// one. A file that exists but cannot be read, parsed, or validated IS an
// error: callers treat that as fail-closed, because a garbled policy must not
// degrade into no policy.
func loadConfig() (*bailiffConfig, error) {
	raw, err := os.ReadFile(configFile)
	if os.IsNotExist(err) {
		if os.Getenv(requireConfigEnvVar) == "1" {
			return nil, fmt.Errorf("%s is missing and %s=1: refusing to run without an endpoint policy", configFile, requireConfigEnvVar)
		}
		return &bailiffConfig{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", configFile, err)
	}
	var cfg bailiffConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("malformed %s: %w", configFile, err)
	}
	if err := cfg.Egress.validate(); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", configFile, err)
	}
	if err := cfg.Judge.validate(cfg.Egress); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", configFile, err)
	}
	if err := cfg.Hub.validate(cfg.Egress); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", configFile, err)
	}
	cfg.fileHash = sha256Hex(raw)
	return &cfg, nil
}

// hash returns the hex SHA-256 of the config file bytes, or "" when no config
// file was present.
func (c *bailiffConfig) hash() string {
	return c.fileHash
}

// envKeys returns the agent's configured env var names, sorted. Only names —
// values may hold credentials, and this list is what the audit log records.
func (c *bailiffConfig) envKeys(agent string) []string {
	keys := make([]string, 0, len(c.Agents[agent].Env))
	for key := range c.Agents[agent].Env {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// envFor returns the agent's endpoint env as KEY=value pairs in sorted order,
// ready to append to an os.Environ()-based environment (os/exec keeps the
// last occurrence of a duplicated key, so these override inherited values).
// It errors when the agent's config is marked required but carries no env, or
// when an enforcing egress policy rejects a configured endpoint. This is the
// single choke point for launch-time (L1) egress enforcement: both callers —
// the interactive session and the judge — resolve their env here.
func (c *bailiffConfig) envFor(agent string) ([]string, error) {
	ac := c.Agents[agent]
	if ac.Required && len(ac.Env) == 0 {
		return nil, fmt.Errorf("%s marks agent %q as required but sets no env for it: refusing to run against default endpoints", configFile, agent)
	}
	pairs := make([]string, 0, len(ac.Env))
	for _, key := range c.envKeys(agent) {
		if err := c.Egress.checkEnvValue(agent, key, ac.Env[key]); err != nil {
			return nil, err
		}
		pairs = append(pairs, key+"="+ac.Env[key])
	}
	return pairs, nil
}

// judgeEnv builds the environment for an agent's judge call: the parent
// environment, the agent's configured endpoint env, and the BAILIFF_JUDGE
// guard that makes bailiff's own hooks stand down in the child. It errors —
// rather than falling back to defaults — when the config is unreadable or
// incomplete, so the judge call is skipped entirely instead of reaching an
// unapproved endpoint. The review then fails open (logged, session
// undisturbed); the endpoint policy fails closed.
func judgeEnv(agent string) ([]string, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, err
	}
	endpointEnv, err := cfg.envFor(agent)
	if err != nil {
		return nil, err
	}
	env := append(os.Environ(), endpointEnv...)
	return append(env, judgeEnvVar+"=1"), nil
}

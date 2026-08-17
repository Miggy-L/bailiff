package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

// writeConfig drops a config file into a fresh working directory and chdirs
// there, so loadConfig reads it the way the real commands do.
func writeConfig(t *testing.T, contents string) {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	if contents == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(configFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configFile, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestConfigMissingFileMeansNoPolicy(t *testing.T) {
	writeConfig(t, "")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("missing config file must not be an error, got: %v", err)
	}
	env, err := cfg.envFor("claude")
	if err != nil || len(env) != 0 {
		t.Fatalf("expected empty env and no error, got env=%v err=%v", env, err)
	}
	if cfg.hash() != "" {
		t.Fatalf("expected empty hash for absent config, got %q", cfg.hash())
	}
}

func TestConfigMalformedFailsClosed(t *testing.T) {
	writeConfig(t, "{not json")
	if _, err := loadConfig(); err == nil {
		t.Fatal("malformed config must be an error, not an empty policy")
	}
}

func TestConfigEnvForSortedPairs(t *testing.T) {
	writeConfig(t, `{"agents": {"claude": {"env": {
		"NODE_EXTRA_CA_CERTS": "/etc/pki/roots.pem",
		"ANTHROPIC_BASE_URL": "https://gw.internal/anthropic"
	}}}}`)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	env, err := cfg.envFor("claude")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ANTHROPIC_BASE_URL=https://gw.internal/anthropic",
		"NODE_EXTRA_CA_CERTS=/etc/pki/roots.pem",
	}
	if len(env) != len(want) || env[0] != want[0] || env[1] != want[1] {
		t.Fatalf("got %v, want %v", env, want)
	}
	// an unconfigured agent is unaffected
	if env, err := cfg.envFor("gemini"); err != nil || len(env) != 0 {
		t.Fatalf("unconfigured agent: got env=%v err=%v", env, err)
	}
}

func TestConfigRequiredWithoutEnvRefuses(t *testing.T) {
	writeConfig(t, `{"agents": {"claude": {"required": true}}}`)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.envFor("claude"); err == nil {
		t.Fatal("required agent with no env must refuse, not fall through to defaults")
	}
	// required with env present is satisfied
	writeConfig(t, `{"agents": {"claude": {"required": true, "env": {"ANTHROPIC_BASE_URL": "https://gw"}}}}`)
	cfg, err = loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.envFor("claude"); err != nil {
		t.Fatalf("required agent with env set must pass, got: %v", err)
	}
}

func TestConfigOldSchemaStillParses(t *testing.T) {
	// pre-egress configs must keep meaning exactly what they meant
	writeConfig(t, `{"agents": {"claude": {"required": true, "env": {"ANTHROPIC_BASE_URL": "https://gw"}}}}`)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Egress.Mode != "" || cfg.Egress.enforcing() {
		t.Fatalf("absent egress section must mean no enforcement, got %+v", cfg.Egress)
	}
	if cfg.Judge.name() != judgeBackendAgent {
		t.Fatalf("absent judge section must mean the agent-CLI judge, got %q", cfg.Judge.name())
	}
	if _, err := cfg.envFor("claude"); err != nil {
		t.Fatalf("old config must still resolve env, got: %v", err)
	}
}

func TestConfigEgressSectionValidatedAtLoad(t *testing.T) {
	for name, contents := range map[string]string{
		"enforce without allow": `{"egress": {"mode": "enforce"}}`,
		"offline remote allow":  `{"egress": {"mode": "offline", "allow": ["gw.internal"]}}`,
		"unknown mode":          `{"egress": {"mode": "strict"}}`,
		"judge unknown backend": `{"judge": {"backend": "vertex"}}`,
		"judge offline agent":   `{"egress": {"mode": "offline"}, "judge": {"backend": "agent"}}`,
	} {
		writeConfig(t, contents)
		if _, err := loadConfig(); err == nil {
			t.Errorf("%s: must fail closed at load, not degrade into no policy", name)
		}
	}
}

func TestConfigRequireConfigEnvVar(t *testing.T) {
	writeConfig(t, "")
	t.Setenv(requireConfigEnvVar, "1")
	if _, err := loadConfig(); err == nil {
		t.Fatal("BAILIFF_REQUIRE_CONFIG=1 with a missing config must refuse")
	}
	t.Setenv(requireConfigEnvVar, "")
	if _, err := loadConfig(); err != nil {
		t.Fatalf("without the guard, a missing config is still no policy, got: %v", err)
	}
}

func TestConfigEnvForEnforcesAllowlist(t *testing.T) {
	writeConfig(t, `{
		"egress": {"mode": "enforce", "allow": ["gw.internal"]},
		"agents": {"claude": {"env": {
			"ANTHROPIC_BASE_URL": "https://api.anthropic.com",
			"NODE_EXTRA_CA_CERTS": "/etc/pki/roots.pem"
		}}}
	}`)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.envFor("claude"); err == nil {
		t.Fatal("enforce mode must refuse an env URL outside the allow list")
	}

	writeConfig(t, `{
		"egress": {"mode": "enforce", "allow": ["gw.internal"]},
		"agents": {"claude": {"env": {
			"ANTHROPIC_BASE_URL": "https://gw.internal/anthropic",
			"NODE_EXTRA_CA_CERTS": "/etc/pki/roots.pem"
		}}}
	}`)
	cfg, err = loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.envFor("claude"); err != nil {
		t.Fatalf("allowlisted URL and non-URL values must pass, got: %v", err)
	}
}

func TestConfigAuditFieldsRedactValues(t *testing.T) {
	writeConfig(t, `{"agents": {"claude": {"env": {"ANTHROPIC_AUTH_TOKEN": "secret-token", "ANTHROPIC_BASE_URL": "https://gw"}}}}`)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	keys := cfg.envKeys("claude")
	want := []string{"ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"}
	if len(keys) != len(want) || keys[0] != want[0] || keys[1] != want[1] {
		t.Fatalf("got %v, want %v", keys, want)
	}
	for _, key := range keys {
		if key == "secret-token" {
			t.Fatal("audit key list must never contain values")
		}
	}
	if cfg.hash() == "" {
		t.Fatal("expected non-empty config hash when a config file is present")
	}
}

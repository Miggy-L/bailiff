package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJudgeConfigValidate(t *testing.T) {
	off := egressConfig{}
	enforce := egressConfig{Mode: egressModeEnforce, Allow: []string{"gw.internal", "bedrock-runtime.us-gov-west-1.amazonaws.com"}}
	offline := egressConfig{Mode: egressModeOffline}
	cases := []struct {
		name    string
		judge   judgeConfig
		egress  egressConfig
		wantErr bool
	}{
		{"absent section", judgeConfig{}, off, false},
		{"explicit agent", judgeConfig{Backend: judgeBackendAgent}, off, false},
		{"agent under offline refused", judgeConfig{}, offline, true},
		{"openai complete", judgeConfig{Backend: judgeBackendOpenAI, Model: "m", BaseURL: "https://gw.internal/v1"}, enforce, false},
		{"openai missing model", judgeConfig{Backend: judgeBackendOpenAI, BaseURL: "https://gw.internal/v1"}, off, true},
		{"openai missing base_url", judgeConfig{Backend: judgeBackendOpenAI, Model: "m"}, off, true},
		{"openai base_url not a URL", judgeConfig{Backend: judgeBackendOpenAI, Model: "m", BaseURL: "gw.internal"}, off, true},
		{"openai unlisted host under enforce", judgeConfig{Backend: judgeBackendOpenAI, Model: "m", BaseURL: "https://api.openai.com/v1"}, enforce, true},
		{"openai loopback under offline", judgeConfig{Backend: judgeBackendOpenAI, Model: "m", BaseURL: "http://127.0.0.1:11434/v1"}, offline, false},
		{"openai remote under offline", judgeConfig{Backend: judgeBackendOpenAI, Model: "m", BaseURL: "https://gw.internal/v1"}, offline, true},
		{"bedrock complete", judgeConfig{Backend: judgeBackendBedrock, Model: "us-gov.anthropic.claude-haiku-4-5-v1:0", Region: "us-gov-west-1"}, enforce, false},
		{"bedrock missing model", judgeConfig{Backend: judgeBackendBedrock, Region: "us-gov-west-1"}, off, true},
		{"bedrock missing region", judgeConfig{Backend: judgeBackendBedrock, Model: "m"}, off, true},
		{"bedrock unlisted region under enforce", judgeConfig{Backend: judgeBackendBedrock, Model: "m", Region: "us-east-1"}, enforce, true},
		{"bedrock under offline refused", judgeConfig{Backend: judgeBackendBedrock, Model: "m", Region: "us-gov-west-1"}, offline, true},
		{"unknown backend", judgeConfig{Backend: "vertex"}, off, true},
	}
	for _, c := range cases {
		if err := c.judge.validate(c.egress); (err != nil) != c.wantErr {
			t.Errorf("%s: validate() error = %v, wantErr %v", c.name, err, c.wantErr)
		}
	}
}

func TestResolveJudgeSelection(t *testing.T) {
	agent := agentRegistry[defaultAgentName]
	cases := []struct {
		name  string
		judge judgeConfig
		want  string
	}{
		{"default is the agent CLI", judgeConfig{}, "agentCLIJudge"},
		{"explicit agent", judgeConfig{Backend: judgeBackendAgent}, "agentCLIJudge"},
		{"openai", judgeConfig{Backend: judgeBackendOpenAI, Model: "m", BaseURL: "http://127.0.0.1:11434/v1"}, "openAIJudge"},
		{"bedrock", judgeConfig{Backend: judgeBackendBedrock, Model: "m", Region: "us-gov-west-1"}, "bedrockJudge"},
	}
	for _, c := range cases {
		backend, err := resolveJudge(&bailiffConfig{Judge: c.judge}, agent)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		got := ""
		switch backend.(type) {
		case agentCLIJudge:
			got = "agentCLIJudge"
		case openAIJudge:
			got = "openAIJudge"
		case bedrockJudge:
			got = "bedrockJudge"
		}
		if got != c.want {
			t.Errorf("%s: resolved %s, want %s", c.name, got, c.want)
		}
	}
	if _, err := resolveJudge(&bailiffConfig{Judge: judgeConfig{Backend: "vertex"}}, agent); err == nil {
		t.Error("unknown backend must not resolve")
	}
}

func TestOpenAIJudge(t *testing.T) {
	t.Setenv("BAILIFF_TEST_JUDGE_TOKEN", "tok-123")
	var gotPath, gotAuth string
	var gotBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = w.Write([]byte(`{"choices": [{"message": {"content": "  CLEAN\n"}}]}`))
	}))
	defer server.Close()

	judge := openAIJudge{
		cfg:    judgeConfig{Backend: judgeBackendOpenAI, Model: "qwen3:8b", BaseURL: server.URL + "/v1", AuthEnv: "BAILIFF_TEST_JUDGE_TOKEN"},
		client: egressHTTPClient(egressConfig{}, "claude"),
	}
	verdict, err := judge.Judge("judge this diff")
	if err != nil {
		t.Fatal(err)
	}
	if verdict != "CLEAN" {
		t.Fatalf("verdict = %q, want trimmed CLEAN", verdict)
	}
	if gotPath != "/v1/chat/completions" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotAuth != "Bearer tok-123" {
		t.Fatalf("auth = %q", gotAuth)
	}
	if gotBody["model"] != "qwen3:8b" {
		t.Fatalf("model = %v", gotBody["model"])
	}
	messages, _ := gotBody["messages"].([]any)
	if len(messages) != 1 {
		t.Fatalf("messages = %v", gotBody["messages"])
	}
	if msg, _ := messages[0].(map[string]any); msg["content"] != "judge this diff" {
		t.Fatalf("prompt not carried: %v", messages[0])
	}
}

func TestOpenAIJudgeErrors(t *testing.T) {
	// a status other than 200 is an error, with the body surfaced
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "model not found", http.StatusNotFound)
	}))
	defer failing.Close()
	judge := openAIJudge{
		cfg:    judgeConfig{Model: "m", BaseURL: failing.URL},
		client: egressHTTPClient(egressConfig{}, "claude"),
	}
	if _, err := judge.Judge("p"); err == nil || !strings.Contains(err.Error(), "model not found") {
		t.Fatalf("expected surfaced error body, got: %v", err)
	}

	// an empty choices array is an error, not an empty verdict
	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices": []}`))
	}))
	defer empty.Close()
	judge.cfg.BaseURL = empty.URL
	if _, err := judge.Judge("p"); err == nil {
		t.Fatal("empty choices must be an error")
	}

	// a configured auth_env that is unset must refuse rather than send unauthenticated
	judge.cfg.AuthEnv = "BAILIFF_TEST_JUDGE_TOKEN_UNSET"
	if _, err := judge.Judge("p"); err == nil || !strings.Contains(err.Error(), "BAILIFF_TEST_JUDGE_TOKEN_UNSET") {
		t.Fatalf("unset auth_env must refuse, got: %v", err)
	}
}

package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// judgeConfig is the "judge" section of the config file: which backend
// produces review verdicts, and where it lives. The default ("" or "agent")
// is the supervising agent's own CLI invoked headlessly — zero setup, but the
// verdict rides the vendor's cloud. The native backends exist so the judge
// prompt (which carries the turn's source diff) can be kept inside an
// authorized boundary bailiff itself enforces: "bedrock" calls the AWS
// Bedrock Converse API (GovCloud partitions included), "openai" calls any
// OpenAI-compatible chat-completions endpoint — an on-prem Ollama/vLLM for
// air-gapped setups, or a FedRAMP-boundary gateway. Native backends dial
// through egressHTTPClient, so the allow list binds them at the socket.
//
//	{
//	  "judge": {
//	    "backend": "bedrock",
//	    "model": "us-gov.anthropic.claude-haiku-4-5-v1:0",
//	    "region": "us-gov-west-1"
//	  }
//	}
//
// AuthEnv (openai backend) names the environment variable holding a bearer
// token — the name, never the value, consistent with the rule that
// credentials never enter the config-derived audit surface.
type judgeConfig struct {
	Backend string `json:"backend"`
	Model   string `json:"model"`
	Region  string `json:"region"`
	BaseURL string `json:"base_url"`
	AuthEnv string `json:"auth_env"`
}

const (
	judgeBackendAgent   = "agent"
	judgeBackendBedrock = "bedrock"
	judgeBackendOpenAI  = "openai"
)

// name normalizes the backend for display and the audit log.
func (j judgeConfig) name() string {
	if j.Backend == "" {
		return judgeBackendAgent
	}
	return j.Backend
}

// validate rejects a judge section that is incomplete or contradicts the
// egress policy, at config load time so a session fails closed at launch
// rather than at the first review. Bedrock's model has no default on purpose:
// usable model IDs vary by account, region, and partition (GovCloud uses
// inference-profile IDs like us-gov.anthropic...); see
// `aws bedrock list-inference-profiles`.
func (j judgeConfig) validate(egress egressConfig) error {
	switch j.Backend {
	case "", judgeBackendAgent:
		if egress.offline() {
			return fmt.Errorf(`egress mode "offline" requires a local judge: the agent-CLI judge calls a cloud model; set judge.backend to "openai" with a loopback base_url`)
		}
		return nil
	case judgeBackendOpenAI:
		if j.Model == "" || j.BaseURL == "" {
			return fmt.Errorf(`judge backend "openai" requires both "model" and "base_url"`)
		}
		host, ok := urlHost(j.BaseURL)
		if !ok {
			return fmt.Errorf("judge base_url %q is not an http(s) URL", j.BaseURL)
		}
		return egress.checkEndpoint("judge base_url host", host)
	case judgeBackendBedrock:
		if egress.offline() {
			return fmt.Errorf(`egress mode "offline" cannot use the "bedrock" judge backend: Bedrock is a network service; use "openai" with a loopback base_url`)
		}
		if j.Model == "" || j.Region == "" {
			return fmt.Errorf(`judge backend "bedrock" requires both "model" and "region" (model IDs vary by account and partition — see: aws bedrock list-inference-profiles)`)
		}
		return egress.checkEndpoint("judge bedrock endpoint", j.bedrockHost())
	default:
		return fmt.Errorf(`unknown judge backend %q (want "agent", "bedrock", or "openai")`, j.Backend)
	}
}

// bedrockHost is the runtime endpoint the region implies, used for the
// launch-time allow-list check; the dialer re-checks whatever host the SDK
// actually resolves.
func (j judgeConfig) bedrockHost() string {
	return "bedrock-runtime." + j.Region + ".amazonaws.com"
}

// judgeBackend is one way to obtain a review verdict for a prompt.
type judgeBackend interface {
	// Judge returns the model's trimmed verdict text.
	Judge(prompt string) (string, error)
	// Describe names the judge for the audit log — model plus where it runs —
	// so every verdict in the trail is attributable to a specific model at a
	// specific place.
	Describe() string
}

// resolveJudge picks the judge backend for a loadConfig-validated config.
func resolveJudge(cfg *bailiffConfig, agent Agent) (judgeBackend, error) {
	switch cfg.Judge.Backend {
	case "", judgeBackendAgent:
		return agentCLIJudge{agent: agent}, nil
	case judgeBackendOpenAI:
		return openAIJudge{cfg: cfg.Judge, client: egressHTTPClient(cfg.Egress, agent.Name())}, nil
	case judgeBackendBedrock:
		return bedrockJudge{cfg: cfg.Judge, client: egressHTTPClient(cfg.Egress, agent.Name())}, nil
	}
	return nil, fmt.Errorf("unknown judge backend %q", cfg.Judge.Backend)
}

// agentCLIJudge is the default backend: the supervising agent's own CLI run
// headlessly. The child runs under the session's endpoint policy with the
// BAILIFF_JUDGE guard set (judgeEnv fails closed if the policy can't be
// resolved), so bailiff's own hooks stand down inside it.
type agentCLIJudge struct {
	agent Agent
}

func (a agentCLIJudge) Judge(prompt string) (string, error) {
	env, err := judgeEnv(a.agent.Name())
	if err != nil {
		return "", err
	}
	judge := a.agent.JudgeCommand(prompt)
	judge.Env = env
	verdict, err := judge.Output()
	if err != nil {
		return "", fmt.Errorf("judge call failed: %w", err)
	}
	return strings.TrimSpace(string(verdict)), nil
}

func (a agentCLIJudge) Describe() string {
	return a.agent.JudgeModel()
}

// openAIJudge calls a chat-completions endpoint speaking the OpenAI wire
// format — the de facto lingua franca of local model servers (Ollama,
// llama.cpp, vLLM) and LLM gateways. Stdlib only; no SDK. No BAILIFF_JUDGE
// guard is needed: nothing is spawned, so there are no hooks to stand down.
type openAIJudge struct {
	cfg    judgeConfig
	client *http.Client
}

func (o openAIJudge) Judge(prompt string) (string, error) {
	body, err := json.Marshal(map[string]any{
		"model":    o.cfg.Model,
		"messages": []map[string]string{{"role": "user", "content": prompt}},
		"stream":   false,
	})
	if err != nil {
		return "", fmt.Errorf("judge call failed: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(o.cfg.BaseURL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("judge call failed: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if o.cfg.AuthEnv != "" {
		token := os.Getenv(o.cfg.AuthEnv)
		if token == "" {
			return "", fmt.Errorf("judge auth_env names %s, which is unset or empty", o.cfg.AuthEnv)
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("judge call failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("judge call failed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		detail := strings.TrimSpace(string(raw))
		if len(detail) > 300 {
			detail = detail[:300] + "..."
		}
		return "", fmt.Errorf("judge call failed: %s: %s", resp.Status, detail)
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("judge call failed: malformed response: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return "", fmt.Errorf("judge call failed: response carried no choices")
	}
	return strings.TrimSpace(parsed.Choices[0].Message.Content), nil
}

func (o openAIJudge) Describe() string {
	host, _ := urlHost(o.cfg.BaseURL)
	return o.cfg.Model + " via openai-compatible " + host
}

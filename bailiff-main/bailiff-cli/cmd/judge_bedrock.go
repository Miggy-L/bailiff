package cmd

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
)

// bedrockJudge calls the AWS Bedrock Converse API directly — no vendor CLI in
// the path — so the judge prompt stays inside whatever AWS partition the
// region names, GovCloud included. Credentials come from the standard AWS
// chain (env, profile, instance role). The egress-enforcing HTTP client is
// injected into the SDK itself, so even its internal calls — STS role
// assumption, the EC2 metadata endpoint — pass through the allow-list dialer;
// deployments using instance roles must allowlist sts.<region>.amazonaws.com
// and 169.254.169.254 alongside the bedrock-runtime endpoint.
type bedrockJudge struct {
	cfg    judgeConfig
	client *http.Client
}

func (b bedrockJudge) Judge(prompt string) (string, error) {
	ctx := context.Background()
	awsCfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion(b.cfg.Region),
		config.WithHTTPClient(b.client),
	)
	if err != nil {
		return "", fmt.Errorf("judge call failed: could not load AWS config: %w", err)
	}
	out, err := bedrockruntime.NewFromConfig(awsCfg).Converse(ctx, &bedrockruntime.ConverseInput{
		ModelId: aws.String(b.cfg.Model),
		Messages: []types.Message{{
			Role:    types.ConversationRoleUser,
			Content: []types.ContentBlock{&types.ContentBlockMemberText{Value: prompt}},
		}},
	})
	if err != nil {
		return "", fmt.Errorf("judge call failed: %w", err)
	}
	return converseText(out)
}

func (b bedrockJudge) Describe() string {
	return b.cfg.Model + " via bedrock " + b.cfg.Region
}

// converseText extracts the concatenated text blocks from a Converse
// response.
func converseText(out *bedrockruntime.ConverseOutput) (string, error) {
	msg, ok := out.Output.(*types.ConverseOutputMemberMessage)
	if !ok {
		return "", fmt.Errorf("judge call failed: response carried no message")
	}
	var text strings.Builder
	for _, block := range msg.Value.Content {
		if t, ok := block.(*types.ContentBlockMemberText); ok {
			text.WriteString(t.Value)
		}
	}
	verdict := strings.TrimSpace(text.String())
	if verdict == "" {
		return "", fmt.Errorf("judge call failed: response carried no text")
	}
	return verdict, nil
}

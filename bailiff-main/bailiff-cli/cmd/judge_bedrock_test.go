package cmd

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
)

func TestConverseText(t *testing.T) {
	out := &bedrockruntime.ConverseOutput{
		Output: &types.ConverseOutputMemberMessage{Value: types.Message{
			Content: []types.ContentBlock{
				&types.ContentBlockMemberText{Value: "  CLEAN"},
				&types.ContentBlockMemberText{Value: "\n"},
			},
		}},
	}
	verdict, err := converseText(out)
	if err != nil {
		t.Fatal(err)
	}
	if verdict != "CLEAN" {
		t.Fatalf("verdict = %q, want trimmed concatenation", verdict)
	}

	if _, err := converseText(&bedrockruntime.ConverseOutput{}); err == nil {
		t.Fatal("response without a message must be an error")
	}

	empty := &bedrockruntime.ConverseOutput{
		Output: &types.ConverseOutputMemberMessage{Value: types.Message{}},
	}
	if _, err := converseText(empty); err == nil {
		t.Fatal("response without text must be an error")
	}
}

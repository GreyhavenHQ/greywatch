package dissector

import (
	"strings"
	"testing"
)

// A streamed assistant reply that is a tool call carries its input as
// incremental input_json_delta chunks. The extractor must accumulate them so
// the tool call has a visible input/summary; otherwise a tool-only reply (very
// common for coding agents) renders as an empty, invisible assistant turn.
func TestExtractResponseFromSSE_AccumulatesToolInput(t *testing.T) {
	body := "event: content_block_start\n" +
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"Bash","input":{}}}` + "\n\n" +
		"event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"command\": \""}}` + "\n\n" +
		"event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"ls -la\"}"}}` + "\n\n" +
		"event: content_block_stop\n" + `data: {"type":"content_block_stop","index":0}` + "\n\n" +
		"event: message_stop\n" + `data: {"type":"message_stop"}` + "\n\n"

	resp := ExtractResponseFromSSE(ParseSSE(body))
	if resp == nil {
		t.Fatal("expected a response")
	}
	if len(resp.ToolCalls) != 1 {
		t.Fatalf("tool calls = %d, want 1", len(resp.ToolCalls))
	}
	tc := resp.ToolCalls[0]
	if tc.Tool != "Bash" {
		t.Errorf("tool = %q, want Bash", tc.Tool)
	}
	if !strings.Contains(tc.InputPreview, "ls -la") {
		t.Errorf("InputPreview = %q, want it to contain the streamed command", tc.InputPreview)
	}
}

package dissector

import (
	"testing"
)

// TestUsageExtraction pins the provider-reported token usage each dissector
// pulls from a captured transaction. Values are the exact counts in the
// fixtures' usage blocks. TestCachedTokens covers the other providers' shapes
// with bodies as the providers document.
func TestUsageExtraction(t *testing.T) {
	// wantRead/wantWrite are the cache split of the input (0 in these fixtures).
	cases := []struct {
		fixture             string
		d                   Dissector
		wantIn              uint32
		wantOut             uint32
		wantRead, wantWrite uint32
	}{
		// OpenAI Chat Completions: usage{prompt_tokens:2619, completion_tokens:6}
		{"aider_openrouter_2459", &OpenAIChatDissector{}, 2619, 6, 0, 0},
		// ChatGPT web app reports NO usage — must stay 0, not error.
		{"openai_web_first_turn", &OpenAIWebDissector{}, 0, 0, 0, 0},
	}
	for _, c := range cases {
		t.Run(c.fixture, func(t *testing.T) {
			f := loadFixture(t, c.fixture)
			r, err := c.d.Extract(ExtractionInput{
				URL: f.URL, Method: f.Method, Host: f.DestinationHost,
				RequestBody: []byte(f.RequestBody), ResponseBody: []byte(f.ResponseBody),
				RequestCT: f.RequestContentType, ResponseCT: f.ResponseContentType,
			})
			if err != nil {
				t.Fatalf("Extract: %v", err)
			}
			var in, out, read, write uint32
			if r.SSEResponse != nil {
				in, out = r.SSEResponse.InputTokens, r.SSEResponse.OutputTokens
				read, write = r.SSEResponse.CacheReadTokens, r.SSEResponse.CacheWriteTokens
			}
			if in != c.wantIn || out != c.wantOut {
				t.Errorf("usage = %d in / %d out, want %d / %d", in, out, c.wantIn, c.wantOut)
			}
			if read != c.wantRead || write != c.wantWrite {
				t.Errorf("cache = %d read / %d write, want %d / %d", read, write, c.wantRead, c.wantWrite)
			}
		})
	}
}

// A non-zero cached count in each OpenAI and Gemini shape
// (the captured fixtures all report 0). Bodies as the providers document.
func TestCachedTokens(t *testing.T) {
	sse := func(event, data string) []SSEEvent { return []SSEEvent{{Event: event, Data: data}} }
	cases := []struct {
		name     string
		got      *SSEResponseData
		in, read uint32
	}{
		{"responses stream", extractOpenAIResponseFromSSE(append(sse("response.output_text.delta", `{"delta":"hi"}`),
			sse("response.completed", `{"response":{"usage":{"input_tokens":2006,"output_tokens":300,"input_tokens_details":{"cached_tokens":1920}}}}`)...)), 2006, 1920},
		{"chat stream", extractChatStreamingResponse([]byte(
			"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n" +
				"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":2006,\"completion_tokens\":3,\"prompt_tokens_details\":{\"cached_tokens\":1920}}}\n\n" +
				"data: [DONE]\n\n")), 2006, 1920},
		{"chat", extractChatNonStreamingResponse([]byte(
			`{"choices":[{"message":{"role":"assistant","content":"hi"}}],"usage":{"prompt_tokens":2006,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":1920}}}`)), 2006, 1920},
		{"gemini stream", extractGoogleStreamingResponse([]byte(
			"data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hi\"}],\"role\":\"model\"}}],\"usageMetadata\":{\"promptTokenCount\":2006,\"candidatesTokenCount\":3,\"cachedContentTokenCount\":1920}}\n\n")), 2006, 1920},
		{"gemini", extractGoogleNonStreamingResponse([]byte(
			`{"candidates":[{"content":{"parts":[{"text":"hi"}],"role":"model"}}],"usageMetadata":{"promptTokenCount":2006,"candidatesTokenCount":3,"cachedContentTokenCount":1920}}`)), 2006, 1920},
	}
	for _, c := range cases {
		if c.got == nil || c.got.InputTokens != c.in || c.got.CacheReadTokens != c.read || c.got.CacheWriteTokens != 0 {
			t.Errorf("%s: %+v", c.name, c.got)
		}
	}
	// Codex over WebSocket: the response.completed frame.
	r, err := (&OpenAIWSDissector{}).Extract(ExtractionInput{
		URL: "wss://chatgpt.com/backend-api/codex/responses", Method: "WS_RESP", Host: "chatgpt.com",
		RequestBody: []byte(`{"type":"response.completed","response":{"id":"r1","model":"gpt-5","output":[{"type":"message","content":[{"type":"output_text","text":"hi"}]}],"usage":{"input_tokens":2006,"output_tokens":3,"input_tokens_details":{"cached_tokens":1920}}}}`),
	})
	if err != nil || r == nil || r.SSEResponse == nil || r.SSEResponse.CacheReadTokens != 1920 || r.SSEResponse.InputTokens != 2006 {
		t.Errorf("ws: %+v %v", r, err)
	}
}

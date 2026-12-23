package provider_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/ai/provider"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTurnMapsChatCompletions(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/chat/completions", r.URL.Path)
		assert.Equal(t, "Bearer sk-test", r.Header.Get("Authorization"))
		body, _ := io.ReadAll(r.Body)
		require.NoError(t, json.Unmarshal(body, &got))
		w.Header().Set("x-litellm-response-cost", "0.0125")
		_, _ = w.Write([]byte(`{"model":"claude-x","choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,
 "tool_calls":[{"id":"call_1","type":"function","function":{"name":"list_endpoints","arguments":"{\"org_id\":\"acme\"}"}}]}}],
 "usage":{"prompt_tokens":120,"completion_tokens":15,"prompt_tokens_details":{"cached_tokens":100}}}`))
	}))
	defer srv.Close()

	c := &provider.LiteLLM{BaseURL: srv.URL + "/", APIKey: "sk-test", HTTP: http.DefaultClient}
	reply, err := c.Turn(context.Background(), provider.TurnRequest{
		Model: "sonnet",
		Messages: []provider.Message{
			{Role: "system", Content: "sys"},
			{Role: "user", Content: "hi"},
			{Role: "assistant", ToolCalls: []provider.ToolCall{{ID: "c0", Name: "get_overview", Arguments: "{}"}}},
			{Role: "tool", ToolCallID: "c0", Content: `{"ok":true}`},
		},
		Tools:     []provider.ToolDef{{Name: "list_endpoints", Description: "d", Parameters: map[string]any{"type": "object"}}},
		MaxTokens: 1000, User: "acme:u1", Tags: []string{"greywatch-analysis"},
	})
	require.NoError(t, err)

	assert.Equal(t, "tool_calls", reply.Finish)
	assert.Equal(t, "claude-x", reply.Model)
	assert.Equal(t, provider.Usage{PromptTokens: 120, CompletionTokens: 15, CachedTokens: 100}, reply.Usage)
	require.NotNil(t, reply.CostUSD)
	assert.InDelta(t, 0.0125, *reply.CostUSD, 1e-9)
	require.Len(t, reply.Message.ToolCalls, 1)
	assert.Equal(t, provider.ToolCall{ID: "call_1", Name: "list_endpoints", Arguments: `{"org_id":"acme"}`}, reply.Message.ToolCalls[0])

	assert.Equal(t, "sonnet", got["model"])
	assert.Equal(t, "acme:u1", got["user"])
	assert.Equal(t, map[string]any{"tags": []any{"greywatch-analysis"}}, got["metadata"])
	msgs := got["messages"].([]any)
	assistant := msgs[2].(map[string]any)
	assert.Nil(t, assistant["content"], "a tool-call-only assistant turn sends null content")
	assert.Equal(t, "get_overview", assistant["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)["name"])
	assert.Equal(t, "sys", msgs[0].(map[string]any)["content"], "no cache marker unless asked")
	tool := msgs[3].(map[string]any)
	assert.Equal(t, "c0", tool["tool_call_id"])
	fn := got["tools"].([]any)[0].(map[string]any)
	assert.Equal(t, "function", fn["type"])
}

func TestRetriesTransientErrorsOnly(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer srv.Close()
	reply, err := (&provider.LiteLLM{BaseURL: srv.URL, HTTP: http.DefaultClient}).Turn(context.Background(), provider.TurnRequest{Model: "m"})
	require.NoError(t, err)
	assert.Equal(t, "ok", reply.Message.Content)
	assert.Equal(t, int32(2), n.Load())

	n.Store(0)
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		http.Error(w, `{"error":"bad model"}`, http.StatusBadRequest)
	}))
	defer bad.Close()
	_, err = (&provider.LiteLLM{BaseURL: bad.URL, HTTP: http.DefaultClient}).Turn(context.Background(), provider.TurnRequest{Model: "m"})
	var perr *provider.Error
	require.ErrorAs(t, err, &perr)
	assert.Equal(t, http.StatusBadRequest, perr.Status)
	assert.Equal(t, int32(1), n.Load(), "a 4xx is not retried")
	assert.NotContains(t, err.Error(), "bad model", "error strings never carry the proxy body")
	assert.Contains(t, perr.Body, "bad model")
}

func TestModelsReadsLiteLLMInfoAndFallsBack(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[
 {"model_name":"sonnet","model_info":{"max_input_tokens":200000,"supports_function_calling":true}},
 {"model_name":"sonnet","model_info":{"max_input_tokens":200000,"supports_function_calling":true}},
 {"model_name":"embed","model_info":{"supports_function_calling":false}},
 {"model_name":"local","model_info":{}}]}`))
	}))
	defer srv.Close()
	models, err := (&provider.LiteLLM{BaseURL: srv.URL, HTTP: http.DefaultClient}).Models(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []provider.ModelInfo{
		{Name: "sonnet", MaxInputTokens: 200000, FunctionCalling: true},
		{Name: "embed"},
		{Name: "local", FunctionCalling: true},
	}, models)

	openai := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/model/info" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"gpt-x"}]}`))
	}))
	defer openai.Close()
	models, err = (&provider.LiteLLM{BaseURL: openai.URL, HTTP: http.DefaultClient}).Models(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []provider.ModelInfo{{Name: "gpt-x", FunctionCalling: true}}, models)

	// A proxy that serves /model/info to admin keys only: the virtual key
	// still lists its models through /v1/models.
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		adminOnly := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/model/info" {
				http.Error(w, `{"error":"admin only"}`, status)
				return
			}
			_, _ = w.Write([]byte(`{"data":[{"id":"gpt-x"}]}`))
		}))
		models, err = (&provider.LiteLLM{BaseURL: adminOnly.URL, HTTP: http.DefaultClient}).Models(context.Background())
		adminOnly.Close()
		require.NoError(t, err, status)
		assert.Equal(t, []provider.ModelInfo{{Name: "gpt-x", FunctionCalling: true}}, models, status)
	}

	// A key the proxy refuses everywhere still fails.
	refused := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no", http.StatusUnauthorized)
	}))
	defer refused.Close()
	_, err = (&provider.LiteLLM{BaseURL: refused.URL, HTTP: http.DefaultClient}).Models(context.Background())
	require.Error(t, err)
}

// Loopback is allowed (local models); the rest is refused.
func TestSafeClientAllowsLoopbackRefusesMetadataAndRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"llama3"}]}`))
	}))
	defer srv.Close()
	models, err := (&provider.LiteLLM{BaseURL: srv.URL + "/v1", MaxRetries: -1}).Models(context.Background())
	require.NoError(t, err, "the default client reaches a loopback model server")
	assert.Equal(t, []provider.ModelInfo{{Name: "llama3", FunctionCalling: true}}, models)

	for _, u := range []string{
		"http://169.254.169.254/latest/meta-data", "http://0.0.0.0:1/",
		"http://[fd00:ec2::254]/latest/meta-data", "http://100.100.100.200/latest/meta-data",
	} {
		res, err := provider.SafeClient(2 * time.Second).Get(u)
		if res != nil {
			_ = res.Body.Close()
		}
		assert.ErrorIs(t, err, provider.ErrRefusedAddress, u)
		assert.Contains(t, provider.PublicError(err), "not allowed")
	}
	redirect := httptest.NewServer(http.RedirectHandler("http://example.com/", http.StatusTemporaryRedirect))
	defer redirect.Close()
	c := provider.SafeClient(2 * time.Second)
	c.Transport = http.DefaultTransport // loopback test server; only the redirect rule is under test
	res, err := c.Get(redirect.URL)
	require.NoError(t, err)
	_ = res.Body.Close()
	assert.Equal(t, http.StatusTemporaryRedirect, res.StatusCode, "redirects are not followed")
}

func TestHeaders(t *testing.T) {
	assert.Equal(t, "app:greywatch", provider.HeaderTags(" "))
	assert.Equal(t, "app:greywatch,context:ask", provider.HeaderTags("ask"))
	assert.Equal(t, "app:greywatch,context:Daily fleet health", provider.HeaderTags("Daily, fleet\r\nhealth"))
	assert.Equal(t, "app:greywatch,context:"+strings.Repeat("é", 100), provider.HeaderTags(strings.Repeat("é", 150)))
	assert.Equal(t, "greywatch/dev", provider.UserAgent(""))

	var ua, tags string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua, tags = r.Header.Get("User-Agent"), r.Header.Get("x-llmproxy-tags")
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()
	_, err := (&provider.LiteLLM{BaseURL: srv.URL, HTTP: http.DefaultClient, UserAgent: provider.UserAgent("1.2.3"), Context: "model check"}).Models(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "greywatch/1.2.3", ua)
	assert.Equal(t, "app:greywatch,context:model check", tags)

	// Without Context no LiteLLM header is sent.
	tags = "unset"
	_, err = (&provider.LiteLLM{BaseURL: srv.URL, HTTP: http.DefaultClient}).Models(context.Background())
	require.NoError(t, err)
	assert.Empty(t, tags)
}

// A base URL may end in /v1 (OpenAI style), and a server
// that answers /model/info with 200 and no data is asked /v1/models.
func TestBaseURLWithV1AndModelInfoFallbacks(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/model/info":
			_, _ = w.Write([]byte(`{"error":"Unexpected endpoint or method. (GET /model/info)"}`))
		case "/v1/models":
			_, _ = w.Write([]byte(`{"data":[{"id":"qwen3"}]}`))
		case "/v1/chat/completions":
			_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := &provider.LiteLLM{BaseURL: srv.URL + "/v1/", HTTP: http.DefaultClient}
	models, err := c.Models(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []provider.ModelInfo{{Name: "qwen3", FunctionCalling: true}}, models)
	_, err = c.Turn(context.Background(), provider.TurnRequest{Model: "qwen3"})
	require.NoError(t, err)
	assert.Equal(t, []string{"/model/info", "/v1/models", "/v1/chat/completions"}, paths)

	for _, status := range []int{http.StatusBadRequest, http.StatusMethodNotAllowed} {
		refuses := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/model/info" {
				http.Error(w, "no", status)
				return
			}
			_, _ = w.Write([]byte(`{"data":[{"id":"m"}]}`))
		}))
		models, err = (&provider.LiteLLM{BaseURL: refuses.URL, HTTP: http.DefaultClient}).Models(context.Background())
		refuses.Close()
		require.NoError(t, err, status)
		assert.Equal(t, []provider.ModelInfo{{Name: "m", FunctionCalling: true}}, models, status)
	}
}

func TestTurnMarksTheSystemMessageForCaching(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&got))
		_, _ = w.Write([]byte(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}],
 "usage":{"prompt_tokens":3000,"completion_tokens":5,"cache_read_input_tokens":2500}}`))
	}))
	defer srv.Close()
	reply, err := (&provider.LiteLLM{BaseURL: srv.URL, HTTP: http.DefaultClient}).Turn(context.Background(), provider.TurnRequest{
		Model: "claude", CacheSystem: true,
		Messages: []provider.Message{{Role: "system", Content: "sys"}, {Role: "user", Content: "hi"}},
	})
	require.NoError(t, err)
	msgs := got["messages"].([]any)
	assert.Equal(t, []any{map[string]any{"type": "text", "text": "sys", "cache_control": map[string]any{"type": "ephemeral"}}},
		msgs[0].(map[string]any)["content"])
	assert.Equal(t, "hi", msgs[1].(map[string]any)["content"], "only the system message is marked")
	assert.Equal(t, 2500, reply.Usage.CachedTokens, "LiteLLM's Anthropic cache reads count as cached")
}

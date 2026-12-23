// Package provider talks to the model through an OpenAI-compatible
// chat-completions endpoint. The supported deployment is a LiteLLM proxy,
// which routes each request to the model it serves under that name.
//
// The user picks any OpenAI-compatible base URL
// (LiteLLM, OpenAI, OpenRouter, Ollama, LM Studio), so a base URL may end
// in /v1 and may be a loopback address.
package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// Provider is one model backend. The runner depends only on this interface.
type Provider interface {
	Turn(ctx context.Context, req TurnRequest) (Reply, error)
	Models(ctx context.Context) ([]ModelInfo, error)
}

// Message is one chat message. Role is system, user, assistant, or tool.
type Message struct {
	Role       string
	Content    string
	ToolCalls  []ToolCall // assistant only
	ToolCallID string     // tool only
}

// ToolCall is a function call requested by the model. Arguments is the raw
// JSON text the model produced; it can be invalid.
type ToolCall struct {
	ID        string
	Name      string
	Arguments string
}

// ToolDef is a function the model may call. Parameters is a JSON schema.
type ToolDef struct {
	Name        string
	Description string
	Parameters  map[string]any
}

// TurnRequest is one model turn.
type TurnRequest struct {
	Model     string
	Messages  []Message
	Tools     []ToolDef
	MaxTokens int
	// User and Tags attribute spend in the proxy. They carry IDs only.
	User string
	Tags []string
	// CacheSystem marks the system message with cache_control, so the tools
	// and system prompt are cached on providers with explicit prompt
	// caching (Anthropic). Other providers cache a repeated prefix by
	// themselves, and some (Gemini) bill extra for an explicit cache, so the
	// caller sets it only for Anthropic models.
	CacheSystem bool
}

// Usage is the token count of one turn.
type Usage struct {
	PromptTokens     int
	CompletionTokens int
	// CachedTokens are the prompt tokens served from the provider's prompt
	// cache. They are part of PromptTokens.
	CachedTokens int
}

// Reply is the assistant message of one turn.
type Reply struct {
	Message Message
	// Finish is the finish_reason: stop, tool_calls, length, content_filter.
	Finish string
	Usage  Usage
	// CostUSD is the proxy's cost for this turn, nil when not reported.
	CostUSD *float64
	// Model is the model that served the turn, as the proxy reports it.
	Model string
}

// ModelInfo describes one model the key can use.
type ModelInfo struct {
	Name            string `json:"name"`
	MaxInputTokens  int    `json:"max_input_tokens,omitempty"`
	FunctionCalling bool   `json:"function_calling"`
}

// Error is a non-2xx response from the proxy.
type Error struct {
	Status int
	Body   string
}

// Error leaves out Body: proxy error bodies can echo request messages, which
// hold captured content, and errors end up in logs.
func (e *Error) Error() string {
	return fmt.Sprintf("model proxy returned HTTP %d", e.Status)
}

// LiteLLM is a client for a LiteLLM proxy (or any OpenAI-compatible endpoint).
type LiteLLM struct {
	BaseURL string // e.g. https://llm.internal.example.com
	APIKey  string // LiteLLM virtual key
	HTTP    *http.Client
	// MaxRetries applies to 429, 5xx, and connection errors. Zero means 2;
	// a negative value disables retries.
	// HTTP nil uses SafeClient.
	MaxRetries int
	// OnRetry, if set, is told about each failed attempt before the retry
	// (shown as a run step). It never gets the API key.
	OnRetry func(attempt int, err error, wait time.Duration)
	// UserAgent is sent as User-Agent (see UserAgent); empty keeps Go's.
	UserAgent string
	// Context names what the request is for, such as a task name. It goes
	// into the x-llmproxy-tags header (see HeaderTags).
	// The header is sent only when Context is set; the
	// helper talks to any OpenAI-compatible server, not only LiteLLM.
	Context string
}

// UserAgent is the User-Agent for proxy requests.
func UserAgent(version string) string {
	if version == "" {
		version = "dev"
	}
	return "greywatch/" + version
}

// HeaderTags is the x-llmproxy-tags value: app:greywatch, and
// context:<topic> when topic is set. Commas separate tags and control
// characters cannot go in a header, so both become spaces; the topic is
// cut to 100 characters.
func HeaderTags(topic string) string {
	clean := strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r == ',' || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, topic)), " ")
	if r := []rune(clean); len(r) > 100 {
		clean = strings.TrimSpace(string(r[:100]))
	}
	if clean == "" {
		return "app:greywatch"
	}
	return "app:greywatch,context:" + clean
}

func (c *LiteLLM) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return SafeClient(5 * time.Minute)
}

func (c *LiteLLM) url(path string) string {
	// OpenAI-style base URLs end in /v1
	// (http://localhost:11434/v1, https://api.openai.com/v1); the paths
	// below add it again.
	return strings.TrimSuffix(strings.TrimRight(c.BaseURL, "/"), "/v1") + path
}

// Wire types for /v1/chat/completions.
type wireFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type wireToolCall struct {
	ID       string       `json:"id"`
	Type     string       `json:"type"`
	Function wireFunction `json:"function"`
}

type wireMessage struct {
	Role       string         `json:"role"`
	Content    *string        `json:"content"`
	ToolCalls  []wireToolCall `json:"tool_calls,omitempty"`
	ToolCallID string         `json:"tool_call_id,omitempty"`
}

// wireOutMessage is a request message: Content is a string, nil, or a list
// of text blocks (for a cache_control marker).
type wireOutMessage struct {
	Role       string         `json:"role"`
	Content    any            `json:"content"`
	ToolCalls  []wireToolCall `json:"tool_calls,omitempty"`
	ToolCallID string         `json:"tool_call_id,omitempty"`
}

type wireTextBlock struct {
	Type         string         `json:"type"`
	Text         string         `json:"text"`
	CacheControl map[string]any `json:"cache_control,omitempty"`
}

type wireTool struct {
	Type     string `json:"type"`
	Function struct {
		Name        string         `json:"name"`
		Description string         `json:"description,omitempty"`
		Parameters  map[string]any `json:"parameters"`
	} `json:"function"`
}

type wireRequest struct {
	Model     string           `json:"model"`
	Messages  []wireOutMessage `json:"messages"`
	Tools     []wireTool       `json:"tools,omitempty"`
	MaxTokens int              `json:"max_tokens,omitempty"`
	User      string           `json:"user,omitempty"`
	Metadata  map[string]any   `json:"metadata,omitempty"`
}

type wireResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message      wireMessage `json:"message"`
		FinishReason string      `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens        int `json:"prompt_tokens"`
		CompletionTokens    int `json:"completion_tokens"`
		PromptTokensDetails struct {
			CachedTokens int `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
		// LiteLLM also reports Anthropic cache reads here.
		CacheReadInputTokens int `json:"cache_read_input_tokens"`
	} `json:"usage"`
}

func toWire(m Message, cache bool) wireOutMessage {
	w := wireOutMessage{Role: m.Role, ToolCallID: m.ToolCallID}
	// An assistant turn with only tool calls sends null content: some
	// backends reject an empty text block.
	switch {
	case cache && m.Content != "":
		w.Content = []wireTextBlock{{Type: "text", Text: m.Content, CacheControl: map[string]any{"type": "ephemeral"}}}
	case m.Content != "" || len(m.ToolCalls) == 0:
		w.Content = m.Content
	}
	for _, tc := range m.ToolCalls {
		w.ToolCalls = append(w.ToolCalls, wireToolCall{ID: tc.ID, Type: "function", Function: wireFunction{Name: tc.Name, Arguments: tc.Arguments}})
	}
	return w
}

// Turn sends one chat-completions request.
func (c *LiteLLM) Turn(ctx context.Context, req TurnRequest) (Reply, error) {
	body := wireRequest{Model: req.Model, MaxTokens: req.MaxTokens, User: req.User}
	for _, m := range req.Messages {
		body.Messages = append(body.Messages, toWire(m, req.CacheSystem && m.Role == "system"))
	}
	for _, t := range req.Tools {
		var wt wireTool
		wt.Type = "function"
		wt.Function.Name, wt.Function.Description, wt.Function.Parameters = t.Name, t.Description, t.Parameters
		body.Tools = append(body.Tools, wt)
	}
	if len(req.Tags) > 0 {
		body.Metadata = map[string]any{"tags": req.Tags}
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return Reply{}, err
	}
	res, data, err := c.do(ctx, http.MethodPost, "/v1/chat/completions", payload)
	if err != nil {
		return Reply{}, err
	}
	var wr wireResponse
	if err := json.Unmarshal(data, &wr); err != nil {
		return Reply{}, fmt.Errorf("model proxy: decode response: %w", err)
	}
	if len(wr.Choices) == 0 {
		return Reply{}, errors.New("model proxy: response has no choices")
	}
	ch := wr.Choices[0]
	reply := Reply{
		Finish: ch.FinishReason,
		Usage: Usage{
			PromptTokens: wr.Usage.PromptTokens, CompletionTokens: wr.Usage.CompletionTokens,
			CachedTokens: max(wr.Usage.PromptTokensDetails.CachedTokens, wr.Usage.CacheReadInputTokens),
		},
		Model: wr.Model,
	}
	reply.Message.Role = "assistant"
	if ch.Message.Content != nil {
		reply.Message.Content = *ch.Message.Content
	}
	for _, tc := range ch.Message.ToolCalls {
		reply.Message.ToolCalls = append(reply.Message.ToolCalls, ToolCall{ID: tc.ID, Name: tc.Function.Name, Arguments: tc.Function.Arguments})
	}
	if v := res.Header.Get("x-litellm-response-cost"); v != "" {
		if cost, err := strconv.ParseFloat(v, 64); err == nil {
			reply.CostUSD = &cost
		}
	}
	return reply, nil
}

// Models lists the models the key can use. It reads LiteLLM's /model/info and
// falls back to the OpenAI /v1/models list, where capabilities are unknown and
// function calling is assumed. The fallback also covers proxies that serve
// /model/info to admin keys only (401/403).
func (c *LiteLLM) Models(ctx context.Context) ([]ModelInfo, error) {
	_, data, err := c.do(ctx, http.MethodGet, "/model/info", nil)
	var perr *Error
	if errors.As(err, &perr) {
		switch perr.Status {
		case http.StatusNotFound, http.StatusUnauthorized, http.StatusForbidden,
			// Other servers refuse the LiteLLM path with these.
			http.StatusBadRequest, http.StatusMethodNotAllowed:
			return c.openAIModels(ctx)
		}
	}
	if err != nil {
		return nil, err
	}
	var info struct {
		Data []struct {
			ModelName string `json:"model_name"`
			ModelInfo struct {
				MaxInputTokens          int   `json:"max_input_tokens"`
				SupportsFunctionCalling *bool `json:"supports_function_calling"`
			} `json:"model_info"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, fmt.Errorf("model proxy: decode model info: %w", err)
	}
	seen := map[string]bool{}
	var out []ModelInfo
	for _, d := range info.Data {
		if d.ModelName == "" || seen[d.ModelName] {
			continue // a model_name can have several deployments
		}
		seen[d.ModelName] = true
		fc := d.ModelInfo.SupportsFunctionCalling == nil || *d.ModelInfo.SupportsFunctionCalling
		out = append(out, ModelInfo{Name: d.ModelName, MaxInputTokens: d.ModelInfo.MaxInputTokens, FunctionCalling: fc})
	}
	if len(out) == 0 {
		// Some servers (LM Studio) answer an unknown path
		// with 200 and an error object, so no model means "not LiteLLM".
		return c.openAIModels(ctx)
	}
	return out, nil
}

func (c *LiteLLM) openAIModels(ctx context.Context) ([]ModelInfo, error) {
	_, data, err := c.do(ctx, http.MethodGet, "/v1/models", nil)
	if err != nil {
		return nil, err
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("model proxy: decode model list: %w", err)
	}
	out := make([]ModelInfo, 0, len(list.Data))
	for _, d := range list.Data {
		out = append(out, ModelInfo{Name: d.ID, FunctionCalling: true})
	}
	return out, nil
}

// do sends one request with retries on 429, 5xx, and connection errors.
func (c *LiteLLM) do(ctx context.Context, method, path string, payload []byte) (*http.Response, []byte, error) {
	retries := c.MaxRetries
	switch {
	case retries == 0:
		retries = 2
	case retries < 0:
		retries = 0 // interactive callers: fail fast
	}
	var lastErr error
	for attempt := 0; ; attempt++ {
		var body io.Reader
		if payload != nil {
			body = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.url(path), body)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
		if c.UserAgent != "" {
			req.Header.Set("User-Agent", c.UserAgent)
		}
		if c.Context != "" { // LiteLLM-only header, optional
			req.Header.Set("x-llmproxy-tags", HeaderTags(c.Context))
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := c.client().Do(req)
		var wait time.Duration
		if err == nil {
			data, readErr := io.ReadAll(io.LimitReader(res.Body, 32<<20))
			_ = res.Body.Close()
			switch {
			case readErr != nil:
				lastErr = readErr
			case res.StatusCode >= 200 && res.StatusCode < 300:
				return res, data, nil
			default:
				lastErr = &Error{Status: res.StatusCode, Body: truncate(string(data), 512)}
				if res.StatusCode != http.StatusTooManyRequests && res.StatusCode < 500 {
					return nil, nil, lastErr
				}
				if s, convErr := strconv.Atoi(res.Header.Get("Retry-After")); convErr == nil {
					wait = time.Duration(min(s, 30)) * time.Second
				}
			}
		} else {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			lastErr = err
		}
		if attempt >= retries {
			return nil, nil, lastErr
		}
		if wait == 0 {
			wait = time.Duration(1<<attempt) * time.Second
		}
		if c.OnRetry != nil {
			c.OnRetry(attempt+1, lastErr, wait)
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// PublicError describes err without the proxy's response body or address, for
// users who did not configure the proxy.
func PublicError(err error) string {
	var e *Error
	switch {
	case errors.As(err, &e):
		return fmt.Sprintf("the model proxy returned HTTP %d", e.Status)
	case errors.Is(err, ErrRefusedAddress):
		return "the model proxy address is not allowed (link-local or cloud metadata)" // loopback is allowed
	case errors.Is(err, context.DeadlineExceeded):
		return "the model proxy did not answer in time"
	default:
		return "the model proxy request failed"
	}
}

// SafeClient is an HTTP client for URLs that a user or admin chooses (model
// proxies, webhooks). It does not follow redirects, and it refuses to connect
// to loopback, link-local (cloud metadata), other cloud metadata addresses,
// unspecified, and multicast addresses. Private
// (RFC 1918) addresses stay allowed: an on-prem proxy usually runs on one.
//
// Loopback is allowed. The helper runs as the user, who
// picks the URL, and a local model (Ollama, LM Studio) listens on loopback.
// A redirect is still not followed: it would send the API key elsewhere.
func SafeClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: refuseInternal}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = dialer.DialContext
	transport.Proxy = nil // the check must see the real destination
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ErrRefusedAddress is returned for a destination SafeClient refuses.
var ErrRefusedAddress = errors.New("refused: link-local, cloud metadata, or unspecified address") // loopback allowed

func refuseInternal(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	// No ip.IsLoopback() (see SafeClient).
	if ip == nil || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() ||
		slices.ContainsFunc(metadataIPs, ip.Equal) {
		return ErrRefusedAddress
	}
	return nil
}

// metadataIPs are cloud instance-metadata addresses outside the link-local
// ranges: AWS's IPv6 endpoint (in the ULA range, which stays allowed for
// on-prem proxies) and Alibaba Cloud's (in the shared CGNAT range).
var metadataIPs = []net.IP{net.ParseIP("fd00:ec2::254"), net.ParseIP("100.100.100.200")}

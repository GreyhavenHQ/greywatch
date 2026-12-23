// Package client calls the local API for greywatch-ai: HTTP
// over the host's Unix socket. Every
// request carries the AI headers, so the API applies the AI
// switches, the route allowlist and the call log to it.
package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The AI request headers.
const (
	HeaderClient = "X-Greywatch-Client"
	HeaderAgent  = "X-Greywatch-Agent"
	HeaderTool   = "X-Greywatch-Tool"
)

// MaxAgentHeader is the API's limit on X-Greywatch-Agent.
const MaxAgentHeader = 4096

// DefaultTimeout bounds one call. Long, because a content call can wait for
// the user's unlock (Touch ID, polkit), as in the desktop app.
const DefaultTimeout = 180 * time.Second

// Socket is GREYWATCH_API_SOCKET, else the platform default (the same paths
// as the desktop app, app/src-tauri/src/api.rs).
func Socket() string {
	if s := os.Getenv("GREYWATCH_API_SOCKET"); s != "" {
		return s
	}
	return defaultSocket()
}

// Agent describes who makes a request, for the API's call log. Every field
// is optional. The API cannot check it.
type Agent struct {
	Client    string `json:"client,omitempty"`
	Model     string `json:"model,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	Task      string `json:"task,omitempty"`
	Reason    string `json:"reason,omitempty"`
	RunID     string `json:"run_id,omitempty"`
}

// Header is the X-Greywatch-Agent value: base64url (no padding) of the JSON
// object. Text is made one line; long task and reason texts are cut so the
// header stays under MaxAgentHeader.
func (a Agent) Header() string {
	a = Agent{
		Client: clip(oneLine(a.Client), 200), Model: clip(oneLine(a.Model), 200),
		SessionID: clip(oneLine(a.SessionID), 64), Task: clip(oneLine(a.Task), 600),
		Reason: clip(oneLine(a.Reason), 600), RunID: clip(oneLine(a.RunID), 32),
	}
	for {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(a)
		h := base64.RawURLEncoding.EncodeToString(bytes.TrimSpace(b.Bytes()))
		if len(h) <= MaxAgentHeader || (a.Task == "" && a.Reason == "") {
			return h
		}
		a.Task, a.Reason = clip(a.Task, len(a.Task)/2), clip(a.Reason, len(a.Reason)/2)
	}
}

// DecodeAgent reads an X-Greywatch-Agent value (tests and tools).
func DecodeAgent(h string) (Agent, error) {
	var a Agent
	b, err := base64.RawURLEncoding.DecodeString(h)
	if err != nil {
		return a, err
	}
	return a, json.Unmarshal(b, &a)
}

// oneLine turns control characters into spaces and collapses runs of space.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// clip cuts s to at most n bytes on a rune boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Client calls the local API. It is safe for concurrent use.
type Client struct {
	http    *http.Client
	where   string
	Timeout time.Duration // per call; zero uses DefaultTimeout
}

// New returns a client of the API at socket (a Unix socket path).
func New(socket string) *Client {
	return NewWithDialer(socket, func(ctx context.Context) (net.Conn, error) { return dial(ctx, socket) })
}

// NewWithDialer returns a client that connects with dial (tests). where
// names the API in error messages.
func NewWithDialer(where string, dial func(context.Context) (net.Conn, error)) *Client {
	tr := &http.Transport{
		DialContext:         func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  true,
		MaxIdleConnsPerHost: 4,
	}
	return &Client{http: &http.Client{Transport: tr}, where: where}
}

// Request is one API call.
type Request struct {
	Method string // GET when empty
	Path   string // /v1/...
	Query  url.Values
	Body   any // JSON-encoded when not nil
	Agent  Agent
	Tool   string // the catalog tool behind the call; empty for bookkeeping
	// MaxBytes bounds the body read (default 32 MiB); a longer body is cut
	// and Response.Truncated is set.
	MaxBytes int
}

// Response is the API's answer.
type Response struct {
	Status    int
	Body      []byte
	Truncated bool
}

// OK reports a 2xx status.
func (r *Response) OK() bool { return r.Status >= 200 && r.Status <= 299 }

// Err decodes a non-2xx answer as an *APIError; nil for 2xx.
func (r *Response) Err() error {
	if r.OK() {
		return nil
	}
	return DecodeError(r.Status, r.Body)
}

// UnreachableError is a transport failure: the API did not answer.
type UnreachableError struct {
	Where string
	Err   error
}

func (e *UnreachableError) Error() string {
	return fmt.Sprintf("cannot reach the Greywatch API at %s: %v%s", e.Where, e.Err, unreachableHint)
}

func (e *UnreachableError) Unwrap() error { return e.Err }

// Do sends one request. The error is an *UnreachableError when the API did
// not answer; any HTTP answer is a Response (see Response.Err).
func (c *Client) Do(ctx context.Context, req Request) (*Response, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	target := "http://localhost" + req.Path
	if len(req.Query) > 0 {
		target += "?" + req.Query.Encode()
	}
	var body io.Reader
	if req.Body != nil {
		b, err := json.Marshal(req.Body)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	hr, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	hr.Header.Set(HeaderClient, "ai")
	hr.Header.Set(HeaderAgent, req.Agent.Header())
	if req.Tool != "" {
		hr.Header.Set(HeaderTool, req.Tool)
	}
	if body != nil {
		hr.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(hr)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, &UnreachableError{Where: c.where, Err: err}
	}
	defer func() { _ = res.Body.Close() }()
	limit := req.MaxBytes
	if limit <= 0 {
		limit = 32 << 20
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, int64(limit)+1))
	if err != nil {
		return nil, &UnreachableError{Where: c.where, Err: err}
	}
	out := &Response{Status: res.StatusCode, Body: data}
	if len(data) > limit {
		out.Body, out.Truncated = data[:limit], true
	}
	return out, nil
}

// JSON sends req and decodes a 2xx body into out (when not nil). A non-2xx
// answer is an *APIError.
func (c *Client) JSON(ctx context.Context, req Request, out any) error {
	res, err := c.Do(ctx, req)
	if err != nil {
		return err
	}
	if err := res.Err(); err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(res.Body, out); err != nil {
		return fmt.Errorf("decode %s %s: %w", req.Method, req.Path, err)
	}
	return nil
}

// APIError is the API's error body ({"error": "...", "code": "..."}, see
// internal/local/api fail) with the HTTP status.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	switch {
	case e.Code != "" && e.Message != "":
		return fmt.Sprintf("HTTP %d %s: %s", e.Status, e.Code, e.Message)
	case e.Code != "":
		return fmt.Sprintf("HTTP %d %s", e.Status, e.Code)
	case e.Message != "":
		return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("HTTP %d", e.Status)
}

// DecodeError reads an error body. A body that is not the API's error JSON
// keeps only its first 200 bytes as the message.
func DecodeError(status int, body []byte) *APIError {
	e := &APIError{Status: status}
	var w struct {
		Error any    `json:"error"`
		Code  string `json:"code"`
	}
	if json.Unmarshal(body, &w) == nil {
		e.Code = w.Code
		switch v := w.Error.(type) {
		case string:
			e.Message = v
		case map[string]any: // {"error":{"code","message"}}
			if c, ok := v["code"].(string); ok && e.Code == "" {
				e.Code = c
			}
			e.Message, _ = v["message"].(string)
		}
		return e
	}
	e.Message = clip(oneLine(string(body)), 200)
	return e
}

// CodeOf returns the API error code of err, or "".
func CodeOf(err error) string {
	var e *APIError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

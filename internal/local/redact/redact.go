// Package redact strips credentials from HTTP metadata before it reaches the
// local store. Header values and URI query values that look
// like credentials are replaced by "[redacted:<len>]": the name stays, so the
// desktop app can still show that a credential was sent.
//
// Headers are also sealed in the store; this is the second line, for
// anything that leaves the seal (the app's header view after unlock, logs,
// exports).
//
// The header list matches the one the endpoint capture uses, so the two
// agree.
package redact

import (
	"fmt"
	"net/url"
	"strings"
)

// HeaderPatterns are case-insensitive header name patterns. A pattern without
// "*" matches the whole name; "*x" matches a suffix, "x*" a prefix, "*x*" a
// substring.
//
// "*token" and "*credential" are suffixes on purpose: credential headers end
// that way (X-Auth-Token, X-Amz-Security-Token, X-Amz-Credential), while
// rate-limit headers (Anthropic-Ratelimit-Tokens-Remaining) and the CORS
// header Access-Control-Allow-Credentials carry no secret.
var HeaderPatterns = []string{
	"authorization",
	"proxy-authorization",
	"cookie",
	"set-cookie",
	"*api-key*",
	"*apikey*",
	"*api_key*",
	"*token",
	"*secret*",
	"*password*",
	"*credential",
	"*authorization",
	"*signature*",
	"ocp-apim-subscription-key",
	"x-functions-key",
}

// QueryParams are query parameter names (case-insensitive, exact) whose
// values are redacted in a stored URI.
var QueryParams = []string{
	"key", "api_key", "apikey", "api-key",
	"access_token", "token", "id_token", "refresh_token",
	"sig", "signature", "x-amz-signature", "x-amz-credential", "x-amz-security-token",
	"client_secret", "password",
}

// Value is the replacement for a redacted value of n bytes.
func Value(n int) string { return fmt.Sprintf("[redacted:%d]", n) }

// redacted reports whether v is already a Value (a plain frame is redacted
// where it is built, then again by the writer: the length must stay).
func redacted(v string) bool {
	d, ok := strings.CutPrefix(v, "[redacted:")
	if !ok || !strings.HasSuffix(d, "]") || len(d) < 2 {
		return false
	}
	for _, c := range d[:len(d)-1] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// IsSensitiveHeader reports whether a header with this name carries a
// credential.
func IsSensitiveHeader(name string) bool {
	low := strings.ToLower(name)
	for _, p := range HeaderPatterns {
		if matchPattern(p, low) {
			return true
		}
	}
	return false
}

// Headers returns a copy of h with the values of sensitive headers replaced.
// A nil h stays nil; the input is not modified.
func Headers(h map[string][]string) map[string][]string {
	if h == nil {
		return nil
	}
	out := make(map[string][]string, len(h))
	for k, vs := range h {
		if !IsSensitiveHeader(k) {
			out[k] = append([]string(nil), vs...)
			continue
		}
		red := make([]string, len(vs))
		for i, v := range vs {
			red[i] = v
			if !redacted(v) {
				red[i] = Value(len(v))
			}
		}
		out[k] = red
	}
	return out
}

// URI returns uri with the values of sensitive query parameters replaced.
// Everything else is kept byte for byte, including parameter order and
// encoding. A URI without a query is returned unchanged.
func URI(uri string) string {
	q := strings.IndexByte(uri, '?')
	if q < 0 {
		return uri
	}
	path, query := uri[:q], uri[q+1:]
	frag := ""
	if h := strings.IndexByte(query, '#'); h >= 0 {
		query, frag = query[:h], query[h:]
	}
	parts := strings.Split(query, "&")
	changed := false
	for i, part := range parts {
		eq := strings.IndexByte(part, '=')
		if eq < 0 {
			continue
		}
		name, err := url.QueryUnescape(part[:eq])
		if err != nil {
			name = part[:eq]
		}
		if !isSensitiveParam(name) || redacted(part[eq+1:]) {
			continue
		}
		parts[i] = part[:eq+1] + Value(len(part)-eq-1)
		changed = true
	}
	if !changed {
		return uri
	}
	return path + "?" + strings.Join(parts, "&") + frag
}

func isSensitiveParam(name string) bool {
	low := strings.ToLower(name)
	for _, p := range QueryParams {
		if low == p {
			return true
		}
	}
	return false
}

func matchPattern(p, name string) bool {
	pre := strings.HasPrefix(p, "*")
	suf := strings.HasSuffix(p, "*")
	core := strings.Trim(p, "*")
	switch {
	case core == "":
		return pre || suf
	case pre && suf:
		return strings.Contains(name, core)
	case pre:
		return strings.HasSuffix(name, core)
	case suf:
		return strings.HasPrefix(name, core)
	default:
		return name == core
	}
}

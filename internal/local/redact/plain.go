package redact

import (
	"strings"

	"github.com/GreyhavenHQ/greywatch/internal/local/secretscan"
)

// PlainSecret reports whether a plain HTTP request carried a credential:
// a credential header with a value (those Headers hides:
// Authorization, Cookie, X-Api-Key, …), a query parameter URI treats as a
// secret (password, token, key, …), or a credential format anywhere in the
// URI (secretscan). It reads the request before redaction and keeps
// nothing.
func PlainSecret(headers map[string][]string, uri string) bool {
	for k, vs := range headers {
		if !IsSensitiveHeader(k) {
			continue
		}
		for _, v := range vs {
			if strings.TrimSpace(v) != "" {
				return true
			}
		}
	}
	return URI(uri) != uri || len(secretscan.Find(uri)) > 0
}

// StoredURI is uri with sensitive query values and credential formats
// anywhere in it (a token in the path) redacted.
func StoredURI(uri string) string {
	return secretscan.Redact(URI(uri), Value)
}

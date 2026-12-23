package plainhttp

import (
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/greyproxy/endpointwire"
	"github.com/GreyhavenHQ/greywatch/internal/local/redact"
)

// Frame builds the HTTP frame of a plain round trip, as the TLS capture
// builds one for a decrypted transaction (local is the frame's tag). The headers and URI are redacted
// here, so no clear credential leaves the capture (on
// macOS the frames pass through the first host app that polls, which may be
// another user's); PlainSecret keeps the fact that one was sent.
func Frame(tx Txn, sessionID, destIP string, destPort int, local *endpointwire.LocalTag) endpointwire.HTTPTxnFrame {
	return endpointwire.HTTPTxnFrame{
		TS:        time.Now().UnixMilli(),
		Kind:      endpointwire.HTTPTxnKind,
		SessionID: sessionID,
		Local:     local,
		Payload: endpointwire.HTTPTxnPayload{
			RequestID:             NewRequestID(),
			Method:                tx.Method,
			Host:                  tx.Host,
			URI:                   redact.StoredURI(tx.URI),
			Proto:                 tx.Proto,
			StatusCode:            tx.StatusCode,
			DurationMs:            tx.Duration().Milliseconds(),
			DestIP:                destIP,
			DestPort:              destPort,
			RequestHeaders:        redact.Headers(tx.RequestHeaders),
			ResponseHeaders:       redact.Headers(tx.ResponseHeaders),
			RequestBody:           tx.RequestBody,
			RequestBodyTruncated:  tx.RequestBodyTruncated,
			RequestBodyTail:       tx.RequestBodyTail,
			ResponseBody:          tx.ResponseBody,
			ResponseBodyTruncated: tx.ResponseBodyTruncated,
			Plain:                 true,
			PlainSecret:           redact.PlainSecret(tx.RequestHeaders, tx.URI),
		},
	}
}

// Package endpointwire holds the JSON event frames an endpoint produces: net,
// HTTP and fs events, and the device-internal local tag. It is the single
// source of truth for those bytes — the capture code that builds a frame and
// the local store that reads it share these types so the format cannot drift.
//
// It is a leaf: no greyproxy internals, so the capture code and the local
// store can import it without pulling in the proxy machinery.
package endpointwire

import "encoding/json"

// MaxFrameBytes is the frame size limit: an endpoint must not produce a larger
// event frame.
const MaxFrameBytes = 1 << 20

// NetEventKind is the only event kind the net stream carries.
const NetEventKind = "net"

// NetEventFrame is one network event frame. A connection's frames share its
// ConnID and carry its byte totals so far: the "close" frame at its end,
// and before it, for a connection that stays open, an "open" frame and
// "update" frames (see Payload.Phase). A short connection has the close
// frame only. A frame with no ConnID is a connection of its own.
type NetEventFrame struct {
	Seq       int64           `json:"seq"`
	TS        int64           `json:"ts"` // event time, Unix millis UTC
	Kind      string          `json:"kind"`
	SessionID string          `json:"session_id"`        // boot_session_uuid:pid:pidversion
	ConnID    string          `json:"conn_id,omitempty"` // names the connection
	Payload   NetEventPayload `json:"payload"`
	// Local is the local tag (see LocalTag). Device-internal.
	Local *LocalTag `json:"local,omitempty"`
}

// FrameSeq returns the per-kind sequence number. It lets shared code treat
// net and http frames uniformly.
func (f NetEventFrame) FrameSeq() int64 { return f.Seq }

// NetEventPayload is the net-specific body of a NetEventFrame.
type NetEventPayload struct {
	DestIP     string `json:"dest_ip"`
	DestPort   int    `json:"dest_port"`
	Domain     string `json:"domain,omitempty"` // locally-resolved host; omitted if unknown
	Protocol   string `json:"protocol"`         // "tcp" | "udp"
	BytesIn    int64  `json:"bytes_in"`
	BytesOut   int64  `json:"bytes_out"`
	DurationMs int64  `json:"duration_ms"`
	Result     string `json:"result"`          // "observe": the local outcome is in LocalTag.Result
	Phase      string `json:"phase,omitempty"` // "open" | "update" | "close"; empty: as "close"
}

// HTTPTxnKind is the event kind for decrypted HTTP round-trips (only present
// for MITM'd flows).
const HTTPTxnKind = "http"

// HTTPTxnFrame is one HTTP event frame, emitted once per decrypted HTTP
// request observed on a MITM'd connection. Headers are already redacted and the body size-capped where
// the frame is built.
type HTTPTxnFrame struct {
	Seq       int64          `json:"seq"`
	TS        int64          `json:"ts"` // event time, Unix millis UTC
	Kind      string         `json:"kind"`
	SessionID string         `json:"session_id"` // boot_session_uuid:pid:pidversion
	Payload   HTTPTxnPayload `json:"payload"`
	Local     *LocalTag      `json:"local,omitempty"` // device-internal, see LocalTag
}

// FrameSeq returns the per-kind sequence number.
func (f HTTPTxnFrame) FrameSeq() int64 { return f.Seq }

// HTTPTxnPayload is the HTTP-specific body of an HTTPTxnFrame. DestIP/DestPort
// are carried so a transaction can be correlated to its connection (the
// NetEventFrame for the same session/destination). RequestBody is base64 in
// JSON (a []byte), already truncated to the endpoint's cap; RequestHeaders /
// ResponseHeaders are the raw header maps minus the endpoint's redaction set.
// ResponseBody mirrors RequestBody: base64, size-capped, and only present for
// allowlisted (textual) response content types.
type HTTPTxnPayload struct {
	RequestID            string              `json:"request_id"`
	Method               string              `json:"method"`
	Host                 string              `json:"host"`
	URI                  string              `json:"uri"`
	Proto                string              `json:"proto,omitempty"`
	StatusCode           int                 `json:"status_code"`
	DurationMs           int64               `json:"duration_ms"`
	DestIP               string              `json:"dest_ip,omitempty"`
	DestPort             int                 `json:"dest_port,omitempty"`
	RequestHeaders       map[string][]string `json:"request_headers,omitempty"`
	ResponseHeaders      map[string][]string `json:"response_headers,omitempty"`
	RequestBody          []byte              `json:"request_body,omitempty"` // base64 in JSON
	RequestBodyTruncated bool                `json:"request_body_truncated,omitempty"`
	// RequestBodyTail is the final bytes of an over-cap request body (base64 in
	// JSON), shipped only when the body was truncated AND identity-encoded, so
	// end-of-body metadata (an LLM client's conversation id) survives the cap.
	RequestBodyTail       []byte `json:"request_body_tail,omitempty"`
	ResponseBody          []byte `json:"response_body,omitempty"` // base64 in JSON
	ResponseBodyTruncated bool   `json:"response_body_truncated,omitempty"`
	// Dissected is the endpoint's own LLM extraction of this call, present only
	// when a dissector claimed the request. See Dissected.
	Dissected *Dissected `json:"dissected,omitempty"`
	// Plain: the request was read from an unencrypted HTTP/1.x flow (no TLS,
	// no interception).
	Plain bool `json:"plain,omitempty"`
	// PlainSecret: the plain request carried a credential (a credential
	// header, a secret query parameter, a token format in the URI). Set
	// where the frame is built, which redacts the headers and URI before
	// they leave it.
	PlainSecret bool `json:"plain_secret,omitempty"`
}

// Dissected is one LLM API call as the endpoint parsed it, carried beside the
// (size-capped) bodies.
//
// The device parses at the MITM boundary, where it holds the recorded body
// instead of the size-capped copy on the frame, so its extraction is the
// complete one.
//
// Turns is the DELTA — what this call ADDED to the conversation — never the
// history the client resent. That is what makes the stream non-duplicating:
// Anthropic and OpenAI re-send the whole transcript on every call, and a
// reader concatenates deltas in order. Its strings are uncut (convo.Uncut);
// the display budget is applied when rendering.
type Dissected struct {
	Provider string `json:"provider,omitempty"`
	// ConversationID is the provider's threaded conversation id. Empty for
	// providers that thread nothing, where a reader falls back to session_id.
	ConversationID string `json:"conversation_id,omitempty"`
	Model          string `json:"model,omitempty"`
	ClientHint     string `json:"client_hint,omitempty"`
	Subthread      string `json:"subthread,omitempty"`
	Ephemeral      bool   `json:"ephemeral,omitempty"`
	PerTurn        bool   `json:"per_turn,omitempty"`
	MessageCount   int    `json:"message_count,omitempty"`
	// ToolNames is the tool CATALOG the request offered — names only. It is
	// metadata, not content: it is identical on every call of a conversation and
	// never carries what the user said.
	ToolNames    []string `json:"tool_names,omitempty"`
	HasError     bool     `json:"has_error,omitempty"`
	InputTokens  uint32   `json:"input_tokens,omitempty"`
	OutputTokens uint32   `json:"output_tokens,omitempty"`
	// DissectorVersion is the extraction behaviour of the build that produced
	// this (dissector.Version). It tells an extraction made before a parsing
	// fix from one made after it. Absent (0) from builds that predate the
	// field, which is older than any fix and treated as such.
	DissectorVersion int `json:"dissector_version,omitempty"`
	// SystemText is the call's system prompt, capped at the display budget (the
	// text the body path shows). Content, like Turns: it carries the user's own
	// project instructions.
	SystemText string `json:"system_text,omitempty"`
	// Turns is this call's delta, as []convo.Turn. Typed as raw JSON here so
	// endpointwire does not drag the dissectors into every importer of it;
	// convo owns the shape.
	Turns json.RawMessage `json:"turns,omitempty"`
}

// FsEventKind is the event kind for filesystem accesses.
const FsEventKind = "fs"

// FsEventFrame is one fs event frame, emitted once per filesystem operation
// by a monitored process. The fs Seq is an independent per-kind counter, not
// shared with net/http.
type FsEventFrame struct {
	Seq       int64          `json:"seq"`
	TS        int64          `json:"ts"` // event time, Unix millis UTC
	Kind      string         `json:"kind"`
	SessionID string         `json:"session_id"` // boot_session_uuid:pid:pidversion
	Payload   FsEventPayload `json:"payload"`
	Local     *LocalTag      `json:"local,omitempty"` // device-internal, see LocalTag
}

// FrameSeq returns the per-kind sequence number, so shared code treats fs
// frames uniformly with net/http.
func (f FsEventFrame) FrameSeq() int64 { return f.Seq }

// FsEventPayload is the fs-specific body of an FsEventFrame. File CONTENTS never
// ride any field — only the path, the operation, and the local outcome (the fs
// analog of net's placeholder-credentials rule). Path is absolute and, for
// rename/link, is the SOURCE; TargetPath is the destination. Access is set for
// op=open only. The endpoint has already applied the profile's scope when it
// builds a frame.
type FsEventPayload struct {
	Path       string `json:"path"`
	Op         string `json:"op"`                    // open|create|write|mkdir|unlink|rename|truncate|symlink|link|setattr|exec
	Access     string `json:"access,omitempty"`      // read|write|readwrite (op=open only)
	TargetPath string `json:"target_path,omitempty"` // rename/link destination
	IsDir      bool   `json:"is_dir,omitempty"`
	Result     string `json:"result"` // "observe": the local outcome is in LocalTag.Result
}

// LocalTag is the device-internal tag on an event frame:
// which local profile captured it and which process produced
// it. The extension sets it; the host writes it to the local store. The tag
// never leaves the device.
type LocalTag struct {
	Profile string `json:"profile"`       // local profile id ("default" or a user profile id)
	Exe     string `json:"exe,omitempty"` // signing id, or the executable path when unsigned
	ExePath string `json:"exe_path,omitempty"`
	// TeamID is the program's code-signing team (macOS), set only when the
	// signature was verified. The local writer needs it to tell Greywatch's
	// own programs from a program at the same path.
	TeamID string `json:"team_id,omitempty"`
	// Sensitive marks a read of a sensitive path:
	// stored one row per read, never compacted.
	Sensitive bool `json:"sensitive,omitempty"`
	// Result and Rule: the local layer's outcome when it is not observe
	// (allow, deny, would_deny, deny_unenforceable), with its rule
	// ("local:<profile>/<n>"). The frame's Result stays "observe".
	Result string `json:"result,omitempty"`
	Rule   string `json:"rule,omitempty"`
	// UID is the frame owner's uid on a host that serves several users
	// (Linux greywatchd): it picks that user's local
	// store. 0 = not set (root is never captured).
	UID uint32 `json:"uid,omitempty"`
	// Cache is an HTTP frame's prompt-cache split of its dissected call's
	// input tokens: Dissected has no field for it, so it
	// rides here. nil when none was reported.
	Cache *TokenCache `json:"cache,omitempty"`
	// TLS is the connection's key exchange, set on
	// the net frames after its handshake was read; nil before, or when the
	// flow is not TLS or QUIC.
	TLS *TLSInfo `json:"tls,omitempty"`
}

// TokenCache is the part of a call's input tokens the provider served from
// its prompt cache (Read) and wrote to it (Write, Anthropic only).
type TokenCache struct {
	Read  uint32 `json:"read,omitempty"`
	Write uint32 `json:"write,omitempty"`
}

// CacheOf is the TokenCache of read and write counts; nil when both are 0.
func CacheOf(read, write uint32) *TokenCache {
	if read == 0 && write == 0 {
		return nil
	}
	return &TokenCache{Read: read, Write: write}
}

// TLSInfo is the key exchange of one TLS or QUIC connection as Greywatch saw
// it. Codes are the IANA TLS registry values.
type TLSInfo struct {
	// Posture: pq | classical | legacy | resumed | unknown.
	Posture string `json:"posture"`
	// Leg is where the server's choice was read: passthrough (the app's own
	// handshake), mitm (the upstream handshake, a copy of the app's
	// ClientHello), mitm_go (the upstream handshake by Go's crypto/tls: the
	// offer is Go's, not the app's).
	Leg     string `json:"leg"`
	Version uint16 `json:"version,omitempty"` // negotiated version (0x0304 = TLS 1.3)
	Group   uint16 `json:"group,omitempty"`   // key exchange group the server picked
	Cipher  uint16 `json:"cipher,omitempty"`
	HRR     bool   `json:"hrr,omitempty"` // the server sent a HelloRetryRequest
	PSK     bool   `json:"psk,omitempty"` // the server accepted a resumption PSK
	// The app's ClientHello: supported_groups in its order, the groups it
	// sent key shares for, the highest version it offered, its ALPN list,
	// the ECH extension (real or GREASE) and early data.
	Offered   []uint16 `json:"offered,omitempty"`
	KeyShares []uint16 `json:"key_shares,omitempty"`
	ClientMax uint16   `json:"client_max,omitempty"`
	ALPN      []string `json:"alpn,omitempty"`
	ECH       bool     `json:"ech,omitempty"`
	EarlyData bool     `json:"early_data,omitempty"`
	Cert      *TLSCert `json:"cert,omitempty"` // the server's leaf, when visible
}

// TLSCert is the server's leaf certificate, for context (not part of the
// post-quantum check).
type TLSCert struct {
	Key      string `json:"key"`     // "RSA-2048", "ECDSA P-256", "Ed25519"
	SigAlg   string `json:"sig_alg"` // x509 signature algorithm name
	Subject  string `json:"subject,omitempty"`
	Issuer   string `json:"issuer,omitempty"`
	NotAfter int64  `json:"not_after,omitempty"` // Unix millis
}

// TLSChunkFrame carries raw TLS bytes of one
// direction of a recorded flow from the NE to the host, which decrypts them
// with the app's key log.
type TLSChunkFrame struct {
	TS     int64  `json:"ts"`
	ConnID string `json:"conn_id"` // unique per flow
	Dir    int    `json:"dir"`     // 0 client->server, 1 server->client
	Seq    int    `json:"seq"`     // per (conn, dir), from 0
	Data   []byte `json:"data,omitempty"`
	// End: the flow closed; Lost: bytes were dropped (a bound), so the
	// connection cannot be decrypted past this point.
	End  bool `json:"end,omitempty"`
	Lost bool `json:"lost,omitempty"`
	// Chunks: on the End frame, how many chunks each direction sent, so the
	// host can tell a missing last chunk.
	Chunks    [2]int    `json:"chunks,omitempty"`
	SessionID string    `json:"session_id"`
	Host      string    `json:"host"`
	DestIP    string    `json:"dest_ip"`
	DestPort  int       `json:"dest_port"`
	Local     *LocalTag `json:"local"`
}

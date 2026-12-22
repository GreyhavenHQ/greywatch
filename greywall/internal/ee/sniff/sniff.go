// Package sniff classifies the first client bytes of a redirected TCP
// connection and extracts its destination name without terminating it. It is
// shared by the macOS core (ee/darwin/core) and the Linux daemon;
// each keeps its own read loop, deadline and cap handling.
package sniff

import (
	"bytes"
	"strings"
)

// Cap bounds the client bytes a caller buffers while sniffing before giving
// up (a ClientHello split across records is reassembled up to this size).
const Cap = 16384

// Host inspects buffered client->server bytes and tries to extract the
// destination hostname without terminating the connection.
//
//   - TLS: the ClientHello server_name (SNI) extension.
//   - HTTP: the Host request header.
//
// proto is "tls", "http", or "other". needMore is true when the buffer is a
// prefix that might still yield a host once more bytes arrive; the caller stops
// waiting once it hits its buffer cap. Buffered bytes are never consumed.
func Host(buf []byte) (host, proto string, needMore bool) {
	if len(buf) == 0 {
		return "", "", true
	}

	if buf[0] == 0x16 { // TLS handshake record
		sni, status := clientHelloSNI(buf)
		switch status {
		case sniOK:
			return sni, "tls", false
		case sniIncomplete:
			return "", "tls", true
		default:
			return "", "tls", false
		}
	}

	switch httpClassify(buf) {
	case httpYes:
		if h, ok := httpHost(buf); ok {
			return h, "http", false
		}
		return "", "http", true // headers not fully buffered yet
	case httpMaybe:
		return "", "http", true
	default:
		return "", "other", false
	}
}

const (
	httpNo = iota
	httpMaybe
	httpYes
)

var httpMethods = []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "}

func httpClassify(buf []byte) int {
	for _, m := range httpMethods {
		if bytes.HasPrefix(buf, []byte(m)) {
			return httpYes
		}
	}
	for _, m := range httpMethods {
		if len(buf) < len(m) && bytes.HasPrefix([]byte(m), buf) {
			return httpMaybe
		}
	}
	return httpNo
}

// httpHost returns the Host header value (port stripped). ok is false until the
// full header block (\r\n\r\n) has been buffered.
func httpHost(buf []byte) (string, bool) {
	end := bytes.Index(buf, []byte("\r\n\r\n"))
	if end < 0 {
		return "", false
	}
	headers := buf[:end]
	for _, line := range bytes.Split(headers, []byte("\r\n")) {
		colon := bytes.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		if !strings.EqualFold(string(bytes.TrimSpace(line[:colon])), "host") {
			continue
		}
		value := strings.TrimSpace(string(line[colon+1:]))
		if h, _, err := splitHostPort(value); err == nil {
			return h, true
		}
		return value, true
	}
	return "", true // headers complete, no Host present
}

// splitHostPort strips a trailing :port if present, leaving IPv6 brackets and
// bare hosts intact.
func splitHostPort(s string) (host, port string, err error) {
	if strings.HasPrefix(s, "[") {
		if i := strings.LastIndex(s, "]"); i >= 0 {
			host = s[1:i]
			if len(s) > i+1 && s[i+1] == ':' {
				port = s[i+2:]
			}
			return host, port, nil
		}
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 && !strings.Contains(s[:i], ":") {
		return s[:i], s[i+1:], nil
	}
	return s, "", nil
}

const (
	sniOK = iota
	sniIncomplete
	sniBad
)

// clientHelloSNI parses a TLS ClientHello and returns its SNI. status is sniOK
// when the ClientHello parsed fully (host may be "" if no SNI extension),
// sniIncomplete when more bytes are needed, sniBad when malformed.
func clientHelloSNI(b []byte) (string, int) {
	var hs []byte
	for {
		if len(b) < 5 {
			return "", sniIncomplete
		}
		if b[0] != 0x16 {
			return "", sniBad
		}
		n := int(b[3])<<8 | int(b[4])
		if n == 0 || len(hs)+n > Cap {
			return "", sniBad
		}
		if len(b) < 5+n {
			return "", sniIncomplete
		}
		hs = append(hs, b[5:5+n]...)
		b = b[5+n:]
		if len(hs) < 4 {
			continue
		}
		if hs[0] != 1 {
			return "", sniBad
		}
		size := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if size > Cap-4 {
			return "", sniBad
		}
		if len(hs) >= size+4 {
			hs = hs[:size+4]
			break
		}
	}
	body := hs[4:]

	p := 34 // client_version(2) + random(32)
	if len(body) < p {
		return "", sniBad
	}
	if p+1 > len(body) {
		return "", sniBad
	}
	p += 1 + int(body[p]) // session_id
	if p+2 > len(body) {
		return "", sniBad
	}
	p += 2 + (int(body[p])<<8 | int(body[p+1])) // cipher_suites
	if p+1 > len(body) {
		return "", sniBad
	}
	p += 1 + int(body[p]) // compression_methods
	if p+2 > len(body) {
		return "", sniOK // no extensions => no SNI
	}
	extLen := int(body[p])<<8 | int(body[p+1])
	p += 2
	end := p + extLen
	if end > len(body) {
		end = len(body)
	}
	for p+4 <= end {
		etype := int(body[p])<<8 | int(body[p+1])
		elen := int(body[p+2])<<8 | int(body[p+3])
		p += 4
		if p+elen > end {
			break
		}
		if etype == 0x0000 {
			return serverNameFromExtension(body[p : p+elen]), sniOK
		}
		p += elen
	}
	return "", sniOK
}

func serverNameFromExtension(ext []byte) string {
	if len(ext) < 2 {
		return ""
	}
	listLen := int(ext[0])<<8 | int(ext[1])
	q := 2
	listEnd := 2 + listLen
	if listEnd > len(ext) {
		listEnd = len(ext)
	}
	for q+3 <= listEnd {
		nameType := ext[q]
		nameLen := int(ext[q+1])<<8 | int(ext[q+2])
		q += 3
		if q+nameLen > listEnd {
			break
		}
		if nameType == 0 { // host_name
			return string(ext[q : q+nameLen])
		}
		q += nameLen
	}
	return ""
}

package sniff

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// realClientHello captures the bytes a real TLS client writes as its first
// flight (the ClientHello record) for the given SNI.
func realClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		c := tls.Client(client, &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12})
		_ = c.Handshake() // writes ClientHello, then errors when the pipe closes
		client.Close()
	}()
	buf := make([]byte, 4096)
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := server.Read(buf)
	if err != nil {
		t.Fatalf("reading ClientHello: %v", err)
	}
	server.Close()
	return buf[:n]
}

func TestSniffTLS(t *testing.T) {
	hello := realClientHello(t, "api.example.com")
	host, proto, needMore := Host(hello)
	if needMore || proto != "tls" || host != "api.example.com" {
		t.Fatalf("got host=%q proto=%q needMore=%v", host, proto, needMore)
	}
}

func TestSniffTLSIncomplete(t *testing.T) {
	hello := realClientHello(t, "api.example.com")
	_, proto, needMore := Host(hello[:10]) // truncated record
	if !needMore || proto != "tls" {
		t.Fatalf("got proto=%q needMore=%v, want tls/true", proto, needMore)
	}
}

func TestSniffHTTP(t *testing.T) {
	req := []byte("GET /path HTTP/1.1\r\nHost: example.org:8080\r\nUser-Agent: x\r\n\r\n")
	host, proto, needMore := Host(req)
	if needMore || proto != "http" || host != "example.org" {
		t.Fatalf("got host=%q proto=%q needMore=%v", host, proto, needMore)
	}
}

func TestSniffHTTPPartial(t *testing.T) {
	host, proto, needMore := Host([]byte("GE"))
	if !needMore || proto != "http" || host != "" {
		t.Fatalf("got host=%q proto=%q needMore=%v", host, proto, needMore)
	}
}

func TestSniffHTTPHeadersIncomplete(t *testing.T) {
	_, proto, needMore := Host([]byte("GET / HTTP/1.1\r\nHost: example.org\r\n"))
	if !needMore || proto != "http" {
		t.Fatalf("got proto=%q needMore=%v, want http/true", proto, needMore)
	}
}

func TestSniffOther(t *testing.T) {
	host, proto, needMore := Host([]byte{0x00, 0x01, 0x02, 0x03})
	if needMore || proto != "other" || host != "" {
		t.Fatalf("got host=%q proto=%q needMore=%v", host, proto, needMore)
	}
}

func TestSniffSSHBannerNotBuffered(t *testing.T) {
	// SSH clients don't speak first with TLS/HTTP; classify as other immediately.
	_, proto, needMore := Host([]byte("SSH-2.0-OpenSSH_9.0\r\n"))
	if needMore || proto != "other" {
		t.Fatalf("got proto=%q needMore=%v, want other/false", proto, needMore)
	}
}

func TestClientHelloRecords(t *testing.T) {
	original := realClientHello(t, "example.com")
	body := original[5:]
	for _, size := range []int{1, 3, 7, 31, 256} {
		var records []byte
		for at := 0; at < len(body); at += size {
			end := min(at+size, len(body))
			n := end - at
			records = append(records, 0x16, 3, 3, byte(n>>8), byte(n))
			records = append(records, body[at:end]...)
		}
		host, status := clientHelloSNI(records)
		if host != "example.com" || status != sniOK {
			t.Fatalf("size=%d host=%q status=%d", size, host, status)
		}
	}
}

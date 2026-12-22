package api

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// The program of a change record is the executable of the process that
// connected: here, this test binary.
func TestPeerExe(t *testing.T) {
	if peerExe(nil) != "" {
		t.Fatal("nil connection")
	}
	dir, err := os.MkdirTemp("/tmp", "gwpeer")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	client, err := net.DialUnix("unix", nil, ln.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	server, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	want, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if got := peerExe(server); got != want {
		t.Fatalf("peerExe = %q, want %q", got, want)
	}
}

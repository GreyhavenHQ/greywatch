package client

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
)

func defaultSocket() string {
	if runtime.GOOS == "darwin" {
		// The host app's store dir in its app-group container.
		home, _ := os.UserHomeDir()
		return filepath.Join(home, "Library/Group Containers/group.co.greywatch/data/local/api.sock")
	}
	// greywatchd serves one socket for all users.
	return "/run/greywatch/local-api.sock"
}

func dial(ctx context.Context, socket string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", socket)
}

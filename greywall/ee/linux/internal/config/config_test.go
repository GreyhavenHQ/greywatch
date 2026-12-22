package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDaemonDefaults(t *testing.T) {
	d, err := LoadDaemon(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if d.ProxyPort != DefaultProxyPort || !d.FSEnabled() || !d.PackageIdentityEnabled() || d.Attribution != "auto" {
		t.Fatalf("defaults: %+v", d)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, DaemonOptionsFile), []byte(`{"proxy_port":70000,"fs_monitor":false,"intercept_ports":[80,443]}`), 0o600)
	d, err = LoadDaemon(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d.ProxyPort != DefaultProxyPort || d.FSEnabled() || len(d.InterceptPorts) != 2 {
		t.Fatalf("parsed: %+v", d)
	}
}

func TestLoadDaemonAttribution(t *testing.T) {
	for _, mode := range []string{"auto", "ebpf", "sockdiag", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, DaemonOptionsFile), []byte(`{"attribution":"`+mode+`"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			d, err := LoadDaemon(dir)
			if mode == "unknown" {
				if err == nil {
					t.Fatal("accepted unknown attribution mode")
				}
			} else if err != nil || d.Attribution != mode {
				t.Fatalf("%+v, %v", d, err)
			}
		})
	}
}

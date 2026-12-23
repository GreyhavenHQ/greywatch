package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Daemon holds the optional operator knobs in /etc/greywatch/greywatchd.json.
// Every field has a default; a missing file is the common case.
type Daemon struct {
	// ProxyPort is the local TCP port nftables redirects intercepted flows to.
	ProxyPort int `json:"proxy_port"`
	// InterceptPorts narrows interception to these destination ports. Empty
	// means every TCP port (the macOS behaviour).
	InterceptPorts []int `json:"intercept_ports,omitempty"`
	// ExcludeCIDRs are destinations never redirected, in addition to loopback,
	// link-local and multicast which are always excluded.
	ExcludeCIDRs []string `json:"exclude_cidrs,omitempty"`
	// QUICCapture toggles the diversion of UDP port 443 (QUIC, HTTP/3)
	// through the kernel's packet queue (default on). Off, only TCP is
	// captured and QUIC goes out directly, without a record.
	QUICCapture *bool `json:"quic_capture,omitempty"`
	// FSMonitor toggles filesystem monitoring (default on).
	FSMonitor *bool `json:"fs_monitor,omitempty"`
	// FSRoots lists mount points to watch. Empty = every real filesystem.
	FSRoots []string `json:"fs_roots,omitempty"`
	// PackageIdentity toggles resolving a binary's distro package into
	// signing_id (default on). Costs a dpkg/rpm query per unique binary.
	PackageIdentity *bool `json:"package_identity,omitempty"`
	// LogData enables per-chunk payload previews in the flow log (debug only).
	LogData bool `json:"log_data,omitempty"`
	// Attribution selects the flow→process backend: "auto" (eBPF with sockdiag fallback), "ebpf" (required), "sockdiag".
	Attribution string `json:"attribution,omitempty"`
}

// DefaultProxyPort is chosen away from greyproxy's 4305x range.
const DefaultProxyPort = 44343

// LoadDaemon reads greywatchd.json from etcDir, applying defaults.
func LoadDaemon(etcDir string) (Daemon, error) {
	d := Daemon{ProxyPort: DefaultProxyPort, Attribution: "auto"}
	p := filepath.Join(etcDir, DaemonOptionsFile)
	data, err := os.ReadFile(p) //nolint:gosec // fixed config path
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return d, nil
		}
		return d, fmt.Errorf("%s: %w", p, err)
	}
	if err := json.Unmarshal(data, &d); err != nil {
		return d, fmt.Errorf("%s: %w", p, err)
	}
	if d.ProxyPort <= 0 || d.ProxyPort > 65535 {
		d.ProxyPort = DefaultProxyPort
	}
	if d.Attribution == "" {
		d.Attribution = "auto"
	}
	switch d.Attribution {
	case "auto", "ebpf", "sockdiag":
	default:
		return d, fmt.Errorf("unknown attribution backend %q", d.Attribution)
	}
	return d, nil
}

// FSEnabled / PackageIdentityEnabled / QUICEnabled resolve the three-state
// booleans.
func (d Daemon) FSEnabled() bool { return d.FSMonitor == nil || *d.FSMonitor }

func (d Daemon) QUICEnabled() bool { return d.QUICCapture == nil || *d.QUICCapture }

func (d Daemon) PackageIdentityEnabled() bool { return d.PackageIdentity == nil || *d.PackageIdentity }

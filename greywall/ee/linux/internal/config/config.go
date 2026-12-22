// Package config holds the Linux daemon's paths and options.
package config

// Default locations.
const (
	DefaultEtcDir   = "/etc/greywatch"
	DefaultStateDir = "/var/lib/greywatch"
	DefaultSocket   = "/run/greywatch/ctl.sock"

	DaemonOptionsFile = "greywatchd.json"
	BypassFile        = "mitm-bypass.txt" //nolint:gosec // a file name, not a credential
	PublicCAFile      = "mitm-ca.crt"
)

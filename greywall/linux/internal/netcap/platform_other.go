//go:build !linux

package netcap

import (
	core "github.com/GreyhavenHQ/greywatch/greywall/internal/netcap"
	"github.com/GreyhavenHQ/greywatch/greywall/linux/internal/attrib"
)

// Off Linux there is no redirect; tests drive the capture directly.
func newPlatform(attrib.Resolver) core.Platform { return nil }

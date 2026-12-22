//go:build !linux

package netcap

import (
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/attrib"
	core "github.com/GreyhavenHQ/greywatch/greywall/internal/ee/netcap"
)

// Off Linux there is no redirect; tests drive the capture directly.
func newPlatform(attrib.Resolver) core.Platform { return nil }

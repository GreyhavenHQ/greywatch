package fsmon

import "github.com/GreyhavenHQ/greywatch/internal/greyproxy/engine"

// strongerFsResult returns the stronger of two rule outcomes.
func strongerFsResult(a, b string) string {
	if fsResultRank(b) > fsResultRank(a) {
		return b
	}
	return a
}

func fsResultRank(result string) int {
	switch result {
	case engine.ResultDeny:
		return 4
	case engine.ResultDenyUnenforceable:
		return 3
	case engine.ResultWouldDeny:
		return 2
	case engine.ResultAllow:
		return 1
	default:
		return 0
	}
}

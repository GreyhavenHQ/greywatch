// Package logx is the endpoint daemons' logger: one line
// per event, stderr by default (journald captures it under the Linux unit; a
// daemon can install another sink with SetSink), prefixed with the
// same categories the macOS extension routes to os_log — core / profile /
// flow / data / fs / net / http — so `greywatchctl logs --category X`
// can filter them the way `just log::X` does on a Mac.
package logx

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
)

// Categories. Kept as plain strings so callers can add their own.
const (
	Core    = "core"    // relay setup, dial failures, subsystem lifecycle
	Profile = "profile" // identity and local profile decisions
	Flow    = "flow"    // per-flow SNI/Host events
	Data    = "data"    // verbose per-chunk payload previews
	FS      = "fs"      // filesystem monitor
	Net     = "net"     // net-event stream
	HTTP    = "http"    // http-transaction stream
	CA      = "ca"      // MITM CA trust
	Ctl     = "ctl"     // control socket
)

// Sink is swappable (tests capture lines; the daemon may add a ring buffer for
// `greywatchctl status --recent`). The default writes to stderr.
var sink atomic.Value // func(category, msg string)

func init() {
	sink.Store(func(category, msg string) {
		fmt.Fprintf(os.Stderr, "[greywatch:%s] %s\n", category, msg)
	})
}

// SetSink replaces the output function. Pass nil to restore stderr.
func SetSink(fn func(category, msg string)) {
	if fn == nil {
		fn = func(category, msg string) { fmt.Fprintf(os.Stderr, "[greywatch:%s] %s\n", category, msg) }
	}
	sink.Store(fn)
}

// Logf emits one formatted line under category.
func Logf(category, format string, a ...any) {
	sink.Load().(func(string, string))(SafeText(category), SafeText(fmt.Sprintf(format, a...)))
}

// SafeText keeps remote error text on one terminal/log line without control
// sequences. Printable Unicode remains readable.
func SafeText(s string) string {
	var out strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			q := strconv.QuoteRune(r)
			out.WriteString(q[1 : len(q)-1])
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}

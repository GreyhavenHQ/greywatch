// Command libgreywatchendpoint is the host app's Go library, built as a
// c-archive and linked into GreywatchEE.app. The two system extensions run as
// root and cannot write the user's files, so they hand what they capture to
// the host app, and this library stores it: the local store and its writer
// (local_darwin.go), the ingest of the drained frames, and the local API the
// desktop app uses (api_darwin.go). It also makes the MITM CA.
package main

/*
#include <stdlib.h>

// Callback the host (Swift app) registers so the endpoint's Go log lines surface
// via unified logging. Without it, log.Printf goes to the app's stderr, which a
// GUI app launched via `open` doesn't route to os_log (so the lines vanish).
typedef void (*gw_endpoint_log_cb)(const char *msg);

static void gw_endpoint_invoke_log(gw_endpoint_log_cb cb, const char *msg) {
    if (cb != NULL) {
        cb(msg);
    }
}
*/
import "C"

import (
	"fmt"
	"log"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/mitm"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/panics"
)

var endpointLogCB C.gw_endpoint_log_cb

// endpoint_set_log_cb registers the host's log sink. Call once at startup, so
// the library's lines surface via os_log.
//
//export endpoint_set_log_cb
func endpoint_set_log_cb(cb C.gw_endpoint_log_cb) {
	endpointLogCB = cb
	// Recovered panics (the key-log collector) reach the
	// host log too: panics would otherwise write to stderr.
	panics.SetOutput(func(line string) { endpointLogf("%s", line) })
}

// endpointLogf routes a line to the host log sink, falling back to stderr (visible
// when run as a plain process / in tests) if none is registered.
func endpointLogf(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	if endpointLogCB != nil {
		cmsg := C.CString(msg)
		C.gw_endpoint_invoke_log(endpointLogCB, cmsg)
		C.free(unsafe.Pointer(cmsg))
		return
	}
	log.Printf("greywatch-endpoint: %s", msg)
}

// endpoint_mitm_ca_generate mints a fresh MITM CA and returns its PRIVATE KEY
// PEM (PKCS#8, ECDSA P-256). The host stores this in the keychain (never in a
// world-readable file) and derives the public cert via endpoint_mitm_ca_cert.
// Returns NULL on failure. Free the result with endpoint_free.
//
//export endpoint_mitm_ca_generate
func endpoint_mitm_ca_generate() *C.char {
	_, keyPEM, err := mitm.GenerateCA()
	if err != nil {
		return nil
	}
	return C.CString(string(keyPEM))
}

// endpoint_mitm_ca_cert derives the self-signed CA cert PEM from a key PEM
// returned by endpoint_mitm_ca_generate (preserving the CA identity). The host
// writes this cert to the shared container to install trust and hands it, plus
// the key, to the extension in memory. Returns NULL on failure. Free with
// endpoint_free.
//
//export endpoint_mitm_ca_cert
func endpoint_mitm_ca_cert(keyPEM *C.char) *C.char {
	certPEM, err := mitm.CACertFromKeyPEM([]byte(C.GoString(keyPEM)))
	if err != nil {
		return nil
	}
	return C.CString(string(certPEM))
}

// endpoint_free releases a string returned by this library.
//
//export endpoint_free
func endpoint_free(s *C.char) {
	C.free(unsafe.Pointer(s))
}

func main() {}

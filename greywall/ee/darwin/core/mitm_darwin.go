package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"fmt"
	"sync/atomic"
	"unsafe"
)

// mitmCAPEM holds the MITM CA the app generated and handed us in memory
// (gw_set_mitm_ca). The key never lands in a shared file; the engine forges
// per-SNI leaves with it. nil until the host sets it.
type mitmCAPEM struct{ cert, key []byte }

var mitmCA atomic.Pointer[mitmCAPEM]

// gw_free releases a string returned by this library (e.g. gw_drain_net_events).
//
//export gw_free
func gw_free(s *C.char) {
	C.free(unsafe.Pointer(s))
}

// gw_enable_mitm turns on TLS interception (for the flows the local layer
// wants bodies or request rules for) using the CA the
// host set via gw_set_mitm_ca. The host must call this only AFTER it has
// installed trust for the CA cert, so forged leaves validate. Returns 0 on
// success, 1 otherwise. Idempotent.
//
//export gw_enable_mitm
func gw_enable_mitm() C.int {
	err := enableMITM()
	if err != nil {
		logf(catCore, "mitm: enable failed: %v", err)
		return 1
	}
	logf(catCore, "mitm: interception enabled")
	return 0
}

// gw_mitm_running reports whether the engine is actually intercepting (1) or not
// (0). The app polls this over the provider-message channel instead of reading a
// status file the root extension can't write to the container.
//
//export gw_mitm_running
func gw_mitm_running() C.int {
	if e := proxyEngine; e != nil && e.MITMEnabled() {
		return 1
	}
	return 0
}

// enableMITM enables interception using the in-memory CA the host set via
// gw_set_mitm_ca. The CA's key never touches a shared file.
func enableMITM() error {
	ca := mitmCA.Load()
	if ca == nil {
		return fmt.Errorf("mitm: CA not set (host must call gw_set_mitm_ca)")
	}
	e := proxyEngine
	if e == nil {
		return fmt.Errorf("mitm: engine not initialized")
	}
	return e.EnableMITM(ca.cert, ca.key, nil) // nil = system roots for upstreams
}

// gw_set_mitm_ca hands the engine the MITM CA (cert+key PEM) the app generated.
// The app holds the canonical key in the keychain and passes it here in memory
// via providerConfiguration, so the private key never lands in the (root-
// unwritable, world-readable) app-group container. Call before gw_enable_mitm.
//
//export gw_set_mitm_ca
func gw_set_mitm_ca(certPEM *C.char, keyPEM *C.char) {
	cert := C.GoString(certPEM)
	key := C.GoString(keyPEM)
	if cert == "" || key == "" {
		logf(catCore, "mitm: gw_set_mitm_ca got empty cert or key; ignoring")
		return
	}
	mitmCA.Store(&mitmCAPEM{cert: []byte(cert), key: []byte(key)})
}

func strOr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

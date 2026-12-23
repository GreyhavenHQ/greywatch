package main

import "C"

import (
	"sync"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/audit"
)

// The switch that sets
// SSL_CERT_FILE and REQUESTS_CA_BUNDLE for the user's session
// (Settings.CAEnvSession). The app does the work (RuntimeCAEnv.swift); the
// store has the switch and the local API shows the result.

// caEnvStates are the values of api.Status.CAEnv, by the number the app
// reports.
var caEnvStates = [...]string{"", "on", "other", "untrusted", "failed"}

var (
	caEnvMu       sync.Mutex
	caEnvReported int
	// caEnvAudited is the detail of the conflict the audit log has ("" =
	// none): set only when the record was queued.
	caEnvAudited string
)

// endpoint_ca_env_session returns 1 when the stored switch is on.
//
//export endpoint_ca_env_session
func endpoint_ca_env_session() C.int {
	localMu.Lock()
	st := localStore
	localMu.Unlock()
	if st != nil && st.Settings().CAEnvSession {
		return 1
	}
	return 0
}

// endpoint_ca_env_report takes what the app did with the switch: 0 off,
// 1 the variables are set, 2 a variable holds another value (it stays;
// detail names the variables), 3 the certificate is not trusted, 4 the
// app could not write the certificate file. A conflict goes to the
// capture audit log once per conflict (per app start, and again when the
// variables in it change). The app reports after every run, so a record
// that could not be queued (no writer, queue full) is written by a later
// report.
//
//export endpoint_ca_env_report
func endpoint_ca_env_report(state C.int, detail *C.char) {
	d := ""
	if detail != nil {
		d = C.GoString(detail)
	}
	reportCAEnv(int(state), d)
}

func reportCAEnv(state int, detail string) {
	if state < 0 || state >= len(caEnvStates) {
		state = 0
	}
	caEnvMu.Lock()
	defer caEnvMu.Unlock()
	caEnvReported = state
	if state != caEnvOther {
		caEnvAudited = ""
		return
	}
	if detail == "" {
		detail = "not set, another value is there"
	}
	if detail == caEnvAudited {
		return
	}
	if w := currentWriter(); w != nil && w.Audit(audit.Event{TS: time.Now().UnixMilli(), Reason: audit.CAEnvConflict, Detail: detail}) {
		caEnvAudited = detail
	}
}

// caEnvOther is the reported state "a variable holds another value".
const caEnvOther = 2

func caEnvState() string {
	caEnvMu.Lock()
	defer caEnvMu.Unlock()
	return caEnvStates[caEnvReported]
}

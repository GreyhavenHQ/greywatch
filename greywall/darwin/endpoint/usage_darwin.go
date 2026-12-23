package main

/*
#include <stdint.h>
#include <time.h>

static uint64_t gw_uptime_raw_ns(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }
*/
import "C"

import (
	"encoding/json"
	"sort"
	"sync"
	"time"
	"unsafe"

	"github.com/GreyhavenHQ/greywatch/internal/local/usage"
)

// The system extensions run as root, so
// this user process cannot read their CPU and memory. Each extension reports
// its own (ProcessUsage.swift) on the host's poll; the host passes the
// report here, and the local API adds it to usage.get.

// extStale drops a report older than this (the extension stopped).
const extStale = 15 * time.Second

var extUsage = struct {
	sync.Mutex
	m map[string]usage.Sample
}{m: map[string]usage.Sample{}}

// extReport is ProcessUsage.selfReport().
type extReport struct {
	PID   int    `json:"pid"`
	CPUNs uint64 `json:"cpu_ns"`
	Mem   uint64 `json:"mem"`
	// AtNs is when the extension read it, on CLOCK_UPTIME_RAW (0: an
	// extension without it; then the arrival time).
	AtNs uint64 `json:"at_ns"`
}

// endpoint_ext_usage stores an extension's usage report (JSON) under name.
//
//export endpoint_ext_usage
func endpoint_ext_usage(name *C.char, buf *C.uint8_t, length C.int) {
	if name == nil || buf == nil || length <= 0 {
		return
	}
	var r extReport
	if err := json.Unmarshal(C.GoBytes(unsafe.Pointer(buf), length), &r); err != nil || r.PID <= 0 {
		return
	}
	n := C.GoString(name)
	at := time.Now()
	// Time the sample by when the extension read it: a reply that waited in
	// a busy extension would otherwise shorten or stretch the interval and
	// skew the rate.
	if now := uint64(C.gw_uptime_raw_ns()); r.AtNs > 0 && r.AtNs <= now && now-r.AtNs < uint64(extStale) {
		at = at.Add(-time.Duration(now - r.AtNs))
	}
	extUsage.Lock()
	extUsage.m[n] = usage.Sample{Name: n, PID: r.PID, CPU: time.Duration(r.CPUNs), Mem: r.Mem, At: at}
	extUsage.Unlock()
}

// extUsageSamples are the extensions' recent reports, by name.
func extUsageSamples() []usage.Sample {
	extUsage.Lock()
	defer extUsage.Unlock()
	out := make([]usage.Sample, 0, len(extUsage.m))
	for n, s := range extUsage.m {
		if time.Since(s.At) > extStale {
			delete(extUsage.m, n)
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Package bpfutil holds the shared eBPF loader setup.
package bpfutil

import (
	"sync"

	"github.com/cilium/ebpf/rlimit"
)

// Prepare removes the legacy memlock limit once across both independent loaders.
var Prepare = sync.OnceValue(rlimit.RemoveMemlock)

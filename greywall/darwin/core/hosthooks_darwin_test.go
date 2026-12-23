package main

// The test binary has no host (Swift) side: the open callback is answered at
// once, as a host that opens the flow with no delay, and the read callback
// does nothing. A test that checks one of them replaces it (withFlowHooks).
func init() {
	hostOpenFn.Store(func(fs *flowState) { fs.markHostOpened() })
	hostReadFn.Store(func(uint64) {})
}

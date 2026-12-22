//go:build !linux

package fsmon

// runtime is the OS plumbing; a no-op off Linux so the core compiles and
// tests everywhere.
type runtime struct{}

// Start is unavailable off Linux.
func (m *Monitor) Start(Options) error {
	m.setPhase(Phase{State: "disabled", Reason: "fs monitoring requires Linux"})
	return nil
}

// UpdateSubscriptions is a no-op off Linux.
func (m *Monitor) UpdateSubscriptions() {}

// LocalLayersChanged is a no-op off Linux.
func (m *Monitor) LocalLayersChanged() {}

// Stop is a no-op off Linux.
func (m *Monitor) Stop() {}

func (runtime) sensStatus() (string, uint64, uint64) { return "", 0, 0 }

func (runtime) localProc(int32, procInfo)              {}
func (runtime) localClaim(uint64, string, string) bool { return true }
func (runtime) localEnforcing() bool                   { return false }

func (runtime) localStatus() *LocalEnforceStats { return nil }

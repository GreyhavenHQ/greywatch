package fsmon

// Options configures the Linux runtime.
type Options struct {
	// Roots are mount points to watch. Empty = every real filesystem.
	Roots []string
	// IgnoreDirs is deprecated and ignored. Only events from the daemon itself
	// are suppressed; directory masks would also hide other processes.
	IgnoreDirs []string
}

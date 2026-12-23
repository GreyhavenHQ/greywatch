//go:build !linux

package catrust

// Trust-store mutation is a Linux endpoint feature. Other platforms retain
// portable parsing/fixture tests without importing Linux mount flag constants.
func filesystemWritable(string) bool { return true }

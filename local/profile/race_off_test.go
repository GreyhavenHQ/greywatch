//go:build !race

package profile

// raceSlowdown scales wall-clock bounds in tests (see race_on_test.go).
const raceSlowdown = 1

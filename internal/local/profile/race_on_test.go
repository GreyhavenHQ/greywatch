//go:build race

package profile

// raceSlowdown scales wall-clock bounds in tests: the race detector makes
// the checks about 5–10 times slower (CI runners more).
const raceSlowdown = 10

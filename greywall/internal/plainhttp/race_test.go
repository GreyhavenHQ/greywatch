//go:build race

package plainhttp

// raceEnabled: the tests run with -race, which makes the parser several
// times slower; time bounds take it into account.
const raceEnabled = true

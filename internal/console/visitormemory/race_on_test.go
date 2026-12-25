//go:build race

package visitormemory

// The detector makes the long comparisons about twenty times slower without
// adding anything: they use one goroutine. TestConcurrentUse is for it.
const (
	raceEnabled = true
	histories   = 4
)

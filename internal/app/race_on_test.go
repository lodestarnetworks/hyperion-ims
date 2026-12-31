//go:build race

package app

// raceDetector says that these tests run with the race detector, which makes
// everything take some ten times as long.
const raceDetector = true

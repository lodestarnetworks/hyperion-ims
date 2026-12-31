package n5

// ReservationInventory describes an offline directory, never PCF state.
// Counts classify names and metadata only. No grant has been validated.
type ReservationInventory struct {
	Verdict   string `json:"verdict"`
	Records   int    `json:"records"`
	Temporary int    `json:"temporary"`
	Invalid   int    `json:"invalid"`
}

// Empty requires a completed, stable observation. The zero value fails.
func (i ReservationInventory) Empty() bool {
	return i == (ReservationInventory{Verdict: "empty"})
}

//go:build !linux

package n5

// InspectReservations needs the Linux directory and metadata checks.
func InspectReservations(string) ReservationInventory {
	return ReservationInventory{Verdict: "unsupported"}
}

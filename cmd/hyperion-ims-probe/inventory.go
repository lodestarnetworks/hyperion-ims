package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"

	"lodestarnetworks.co.uk/hyperion-ims/internal/n5"
)

// No common handset flags, configuration lookup or client startup. Even
// usage failures must never echo an argument, path or filesystem error.
func n5Inventory(args []string, w io.Writer) int {
	fs := flag.NewFlagSet("n5-inventory", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var data string
	var supplied bool
	fs.Func("data", "absolute path to offline data.dir", func(value string) error {
		if supplied {
			return errors.New("duplicate data flag")
		}
		data, supplied = value, true
		return nil
	})
	report := n5.ReservationInventory{Verdict: "invalid_input"}
	if fs.Parse(args) == nil && supplied && fs.NArg() == 0 {
		report = n5.InspectReservations(data)
	}
	if json.NewEncoder(w).Encode(report) != nil || !report.Empty() {
		return 1
	}
	return 0
}

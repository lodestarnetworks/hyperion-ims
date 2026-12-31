package config

import (
	"bytes"
	"encoding/json"
	"testing"
)

// The console must be able to save the new controls without adding keys to
// configurations which have never enabled them.
func TestTrialJSONCompatibility(t *testing.T) {
	cfg := Default()
	for _, active := range []bool{false, true} {
		cfg.TAS.Rating.TrackGrants = active
		cfg.SCSCF.ServingRestoration = active
		wire, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"track_grants", "serving_restoration"} {
			if bytes.Contains(wire, []byte(`"`+key+`"`)) != active {
				t.Fatalf("wrong presence of %s", key)
			}
		}
		var decoded Config
		if err := json.Unmarshal(wire, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.TAS.Rating.TrackGrants != active || decoded.SCSCF.ServingRestoration != active {
			t.Fatal("lost opt-in on round trip")
		}
	}
}

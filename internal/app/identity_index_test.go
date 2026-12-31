package app

import (
	"strings"
	"testing"
)

// Keep the old search as an independent check on all identity spellings.
func TestIndexedTrialIdentities(t *testing.T) {
	old := plainNumbers.Load()
	defer plainNumbers.Store(old)
	h := fakeHSS{subs: manySubs(10)}
	for _, plain := range []bool{false, true} {
		plainNumbers.Store(plain)
		h.indexIdentities()
		if h.identities == nil {
			t.Fatal("ordinary trial did not build an index")
		}
		for _, setting := range []bool{plain, !plain} {
			plainNumbers.Store(setting)
			for i, m := range h.subs {
				ids := []string{"", "tel:", "tel:+" + m + ";phone-context=here", "TEL:" + m + ";EXT=7", "tel:++" + m,
					"tel:0" + m, "sip:" + i, "sip:" + m + "@other.example", "sip:+" + m + "@" + testDomain + ";extra",
					"ſip:" + i + "@" + testDomain}
				for _, spell := range []bool{false, true} {
					ids = append(ids, testIdentities(i, m, spell)...)
				}
				for _, id := range ids {
					for _, candidate := range []string{id, strings.ToUpper(id)} {
						wantI, wantM := h.scanIdentity(candidate)
						if gotI, gotM := h.lookup(candidate); gotI != wantI || gotM != wantM {
							t.Fatalf("lookup changed for %q, plain=%v, built=%v", candidate, setting, plain)
						}
					}
				}
			}
		}
	}
	for _, subs := range []map[string]string{{"1": "2", "3": "2"}, {"1": "x"}, {"1": ""}} {
		h.subs = subs
		h.indexIdentities()
		if h.identities != nil {
			t.Error("unexpected index for ambiguous or unusual subscribers")
		}
	}
}

func BenchmarkTrialIdentityLookup(b *testing.B) {
	h := fakeHSS{subs: manySubs(2000)}
	h.indexIdentities()
	query := "sip:+" + manyNumber(3190) + "@" + testDomain
	for _, tc := range []struct {
		name string
		fn   func(string) (string, string)
	}{{"scan", h.scanIdentity}, {"index", h.lookup}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if i, _ := tc.fn(query); i != "001010000013190" {
					b.Fatal("unexpected subscriber")
				}
			}
		})
	}
}

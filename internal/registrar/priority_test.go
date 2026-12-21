package registrar

import (
	"slices"
	"testing"
	"time"
)

func TestContactPriority(t *testing.T) {
	for text, want := range map[string]int{
		"": 1000, "1": 1000, "1.000": 1000, "0": 0, "0.": 0,
		"0.001": 1, "0.01": 10, "0.2": 200, "0.20": 200, "0.200": 200,
		"1.001": 0, "0.9999": 0, "-1": 0, "2": 0, "0.a": 0, "NaN": 0,
	} {
		c := Contact{Q: text}
		if got := c.Priority(); got != want {
			t.Errorf("priority(%q) = %d, want %d", text, got, want)
		}
	}
	s := New()
	r := Registration{IMPU: "sip:test@example.invalid", IMPI: "test"}
	for _, q := range []string{"0.5", "", "0", "0.500", "1.00", "0.051"} {
		r.Contacts = append(r.Contacts, &Contact{URI: "sip:device" + q + "@example.invalid", Q: q, Expires: time.Now().Add(time.Hour)})
	}
	s.Save(r)
	contacts, _, _ := s.InviteContacts(r.IMPU)
	var got []string
	for _, c := range contacts {
		got = append(got, c.Q)
	}
	if !slices.Equal(got, []string{"", "1.00", "0.5", "0.500", "0.051", "0"}) {
		t.Fatalf("contact order must be stable for equivalent preferences: %q", got)
	}
	contacts, _, _ = s.Contacts(r.IMPU)
	got = nil
	for _, c := range contacts {
		got = append(got, c.Q)
	}
	if !slices.Equal(got, []string{"1.00", "0.500", "0.5", "0.051", "0", ""}) {
		t.Fatalf("non-INVITE delivery order changed: %q", got)
	}
}
